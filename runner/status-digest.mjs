#!/usr/bin/env node
// Deterministic APPLEWORM operator status digest.
// No model calls, no MLX dependency. One renderer feeds Slack plus a static HTML/JSON snapshot.

import fs from "node:fs";
import path from "node:path";
import { execFileSync, spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { writeFileLockedAtomicSync, writeJsonLockedAtomicSync } from "./locked-file.mjs";
import { readLogTailLines } from "./log-tail.mjs";
import { collectPipelineMetrics, hardwareGateLabel, hardwareSynthesisPlan, patchBypassHealth, pipelineAlertFeedbackFingerprint, pipelineQueueRowCount, renderPipelineHtml, renderPipelineSlack, variantWorkerProcessLine } from "./pipeline-metrics.mjs";
import {
  PACKAGE_CONVERSION_REPAIR_KINDS as SHARED_PACKAGE_CONVERSION_REPAIR_KINDS,
  PACKAGE_READY_BLOCKING_KINDS as SHARED_PACKAGE_READY_BLOCKING_KINDS,
  OPERATOR_READY_PACKAGE_STATUSES,
  QUEUE_KIND as SHARED_QUEUE_KIND,
  queueKindAutonomousConversionBlocker,
} from "./queue-kinds.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const MEM = process.env.APPLEWORM_MEM_BIN || path.join(ROOT, "bin", "appleworm-mem");
const STATUS_DIR = path.join(ROOT, "data", "status");
const PIPELINE_LATEST_FILE = path.join(ROOT, "data", "learning", "pipeline_latest.json");
const SELF_AUDIT_FINDINGS_FILE = path.join(ROOT, "data", "self_audit_findings.json");
const DOCTOR_ACTIVE_NOTIFIED_FILE = path.join(ROOT, "data", "learning", "doctor_active_notified.json");
const PIPELINE_ALERT_NOTIFIED_FILE = path.join(ROOT, "data", "learning", "pipeline_alert_notified.json");
const PIPELINE_REFRESH_LOCK_FILE = path.join(ROOT, "data", "learning", "pipeline_latest_refresh.lock");
const STATUS_PIPELINE_LATEST_MAX_AGE_SEC = (() => {
  const n = Number(process.env.APPLEWORM_STATUS_PIPELINE_LATEST_MAX_AGE_SEC);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 10 * 60;
})();
const STATUS_PIPELINE_STALE_MAX_AGE_SEC = (() => {
  const n = Number(process.env.APPLEWORM_STATUS_PIPELINE_STALE_MAX_AGE_SEC);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 6 * 60 * 60;
})();
const STATUS_PIPELINE_INLINE_REFRESH = /^(1|true|yes)$/i.test(String(process.env.APPLEWORM_STATUS_PIPELINE_INLINE_REFRESH || ""));
const STATUS_PIPELINE_ASYNC_REFRESH = !/^(0|false|no)$/i.test(String(process.env.APPLEWORM_STATUS_PIPELINE_ASYNC_REFRESH ?? "1"));
const STATUS_PIPELINE_REFRESH_MAX_SEC = (() => {
  const n = Number(process.env.APPLEWORM_STATUS_PIPELINE_REFRESH_MAX_SEC);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 10 * 60;
})();
const now = Math.floor(Date.now() / 1000);
const STATUS_SELF_AUDIT_MAX_AGE_SEC = (() => {
  const n = Number(process.env.APPLEWORM_STATUS_SELF_AUDIT_MAX_AGE_SEC);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 2 * 60 * 60;
})();

function sh(cmd, args = [], opts = {}) {
  try {
    const hasInput = Object.prototype.hasOwnProperty.call(opts, "input");
    return execFileSync(cmd, args, {
      cwd: ROOT,
      encoding: "utf8",
      timeout: opts.timeout || 15000,
      stdio: [hasInput ? "pipe" : "ignore", "pipe", "pipe"],
      input: hasInput ? opts.input : undefined,
      env: { ...process.env, ...(opts.env || {}) },
    }).trim();
  } catch (e) {
    if (opts.throw) throw e;
    return (e.stdout || e.stderr || e.message || "").toString().trim();
  }
}

function lines(s) {
  return String(s || "").split("\n").map((l) => l.trim()).filter(Boolean);
}

function read(file) {
  try { return fs.readFileSync(path.join(ROOT, file), "utf8"); } catch { return ""; }
}
function variantRefreshLines() {
  return [
    ...lines(read("logs/variant-refresh.log")),
    ...lines(read("logs/variant-refresh.launchd.out")),
  ].filter((l) => /DONE:|STALLED|IDLE|ERROR|Killed|ABORT|DEFER/i.test(l));
}

function mlxStatusDetail() {
  return sh("bash", ["scripts/mlx-server.sh", "status-detail"], { timeout: 20000 }) || "unknown";
}

function mlxStatusIsUp(detail) {
  const s = String(detail || "").trim();
  return /^up\b/i.test(s) || /\bstatus=up\b/i.test(s);
}

function isVariantRefreshMLXRestartFailure(line) {
  return /MLX restart.*failed after variant-refresh/i.test(String(line || ""));
}

function displayVariantRefreshLine(line, mlxDetail = "") {
  const raw = String(line || "").trim();
  if (!raw) return "";
  if (isVariantRefreshMLXRestartFailure(raw) && mlxStatusIsUp(mlxDetail)) {
    return `MLX recovered after variant-refresh; ${clip(String(mlxDetail || "up").replaceAll("mlx-community/", ""), 180)}`;
  }
  return raw;
}

function clip(s, n = 180) {
  s = String(s || "").replace(/\s+/g, " ").trim();
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

function parseJson(s, fallback) {
	try { return JSON.parse(s); } catch { return fallback; }
}

function filteredGitStatusLines(text) {
	const raw = lines(text);
	if (!raw.length) return [];
	try {
		return lines(sh(MEM, ["runtime-dirty-filter"], {
			timeout: 15000,
			input: `${raw.join("\n")}\n`,
			throw: true,
		}));
	} catch {
		return raw;
	}
}

function gitState() {
	sh("git", ["update-index", "-q", "--refresh"], { timeout: 15000 });
	const head = sh("git", ["rev-parse", "--short", "HEAD"]);
	const dirty = filteredGitStatusLines(sh("git", ["status", "--porcelain"], { timeout: 15000 }));
	const ahead = sh("git", ["rev-list", "--count", "origin/main..HEAD"]);
	return { head, dirty_count: dirty.length, dirty, ahead: Number(ahead) || 0 };
}

function doctorState() {
  const out = sh(MEM, ["doctor"], { timeout: 90000 }); // doctor runs ~28s (33 checks + probes); a 25s cap truncated it before the "doctor: healthy" line and false-reported "degraded"
  const outLines = lines(out);
  const active = outLines.some((l) => /^\[SKIP\]\s+doctor lock held\b/i.test(l));
  return {
    healthy: /doctor:\s+healthy/i.test(out),
    active,
    warn: outLines.filter((l) => /\[(?:WARN|FAIL|CRIT)\]/i.test(l)),
    key: outLines.filter((l) => /feedback loop ledger|runtime source dirty|appleworm-mem binary\/source parity|submitted-surface denylist|live hunter|live overseer|doctor:|^\[SKIP\]\s+doctor lock held\b/.test(l)),
	};
}

function selfAuditDoctorState(maxAgeSec = STATUS_SELF_AUDIT_MAX_AGE_SEC) {
  try {
    const stat = fs.statSync(SELF_AUDIT_FINDINGS_FILE);
    const ageSec = Math.max(0, Math.floor(Date.now() / 1000 - stat.mtimeMs / 1000));
    const stale = maxAgeSec > 0 && ageSec > maxAgeSec;
    const findings = parseJson(fs.readFileSync(SELF_AUDIT_FINDINGS_FILE, "utf8"), null);
    if (!Array.isArray(findings)) return null;
    const applewormMem = findings.find((row) => String(row?.key || "") === "appleworm-mem")
      || { level: "FAIL", key: "appleworm-mem", detail: "self-audit findings missing appleworm-mem doctor row" };
    const tag = (level) => String(level || "").toUpperCase() === "OK" ? "PASS" : (String(level || "").toUpperCase() === "WARN" ? "WARN" : "FAIL");
    const format = (row) => `[${tag(row?.level)}] ${row?.key || "self-audit"} — ${row?.detail || "no detail"}`;
    const keyNames = new Set(["runner", "overseer", "disk", "appleworm-mem", "push"]);
    const key = findings.filter((row) => keyNames.has(String(row?.key || ""))).map(format);
    const warn = findings
      .filter((row) => {
        const level = String(row?.level || "").toUpperCase();
        return level === "WARN" || level === "CRIT" || level === "FAIL";
      })
      .map(format);
    if (stale) warn.unshift(`[FAIL] self-audit — findings stale ${ageSec}s > ${maxAgeSec}s`);
    const active = /doctor lock held/i.test(String(applewormMem.detail || ""));
    return {
      healthy: String(applewormMem.level || "").toUpperCase() === "OK" && warn.length === 0,
      active,
      warn,
      key,
      source: "self-audit",
      age_sec: ageSec,
      stale,
    };
  } catch {
    return null;
  }
}

function doctorRuntimeSourceClean(doctor = {}) {
	return (doctor.key || []).some((line) => /\[PASS\].*runtime source dirty.*\bclean\b/i.test(String(line || "")));
}

function doctorApplewormMemBinarySourceClean(doctor = {}) {
	return (doctor.key || []).some((line) => /\[PASS\].*appleworm-mem binary\/source parity\b/i.test(String(line || "")));
}

function selfAuditRuntimeSourceDirtyWarn(doctor = {}) {
	if (doctor.source !== "self-audit") return false;
	return [...(doctor.warn || []), ...(doctor.key || [])].some((line) => {
		const text = String(line || "");
		return /\bappleworm-mem\b/i.test(text) && /runtime source dirty|dirty\/untracked/i.test(text) && /\[(?:WARN|FAIL|CRIT)\]/i.test(text);
	});
}

function selfAuditApplewormMemBinarySourceWarn(doctor = {}) {
	if (doctor.source !== "self-audit") return false;
	return [...(doctor.warn || []), ...(doctor.key || [])].some((line) => {
		const text = String(line || "");
		return /\bappleworm-mem\b/i.test(text) && /binary\/source/i.test(text) && /\[(?:WARN|FAIL|CRIT)\]/i.test(text);
	});
}

function resolveDoctorState({ selfAudit = selfAuditDoctorState(), doctor = doctorState, git = null } = {}) {
	if (!selfAudit) return doctor();
	const runtimeSourceWarn = selfAuditRuntimeSourceDirtyWarn(selfAudit);
	const binarySourceWarn = selfAuditApplewormMemBinarySourceWarn(selfAudit);
	if (!runtimeSourceWarn && !binarySourceWarn) return selfAudit;
	if (runtimeSourceWarn && !binarySourceWarn && git && Number(git.dirty_count || 0) === 0) {
		return reconcileDoctorWithGit(selfAudit, git);
	}
	const live = doctor();
	if (runtimeSourceWarn && !doctorRuntimeSourceClean(live)) return selfAudit;
	if (binarySourceWarn && !doctorApplewormMemBinarySourceClean(live)) return selfAudit;
	return live;
}

function reconcileGitWithDoctor(git, doctor) {
	if (!git?.dirty_count || !doctorRuntimeSourceClean(doctor)) return git;
	const fresh = gitState();
	if (fresh.dirty_count === 0) return { ...fresh, dirty_transient: git.dirty };
	return fresh;
}

function dirtyPathFromStatusLine(line = "") {
	const text = String(line || "").trim();
	if (!text) return "";
	if (text.startsWith("R ") || text.startsWith("C ")) {
		const moved = text.lastIndexOf(" -> ");
		return (moved >= 0 ? text.slice(moved + 4) : text.slice(2)).trim().replace(/^"|"$/g, "");
	}
	const match = text.match(/^(?:[MADRCU?!]{1,2}|\?\?)\s+(.+)$/);
	if (match) return match[1].trim().replace(/^"|"$/g, "");
	return text.length > 3 ? text.slice(3).trim().replace(/^"|"$/g, "") : "";
}

function runtimeDirtyPathsFromDoctorLine(line = "") {
	const text = String(line || "");
	if (!/runtime source dirty|dirty\/untracked/i.test(text)) return [];
	const paths = [];
	for (const match of text.matchAll(/(?:^|[\s;,])(?:[ MARCUD?!]{1,2}|\?\?)\s+([A-Za-z0-9_./:+@-]+)/g)) {
		const pathText = String(match[1] || "").trim().replace(/^"|"$/g, "");
		if (pathText && pathText.includes("/")) paths.push(pathText);
	}
	return [...new Set(paths)];
}

function reconcileDoctorWithGit(doctor = {}, git = {}) {
	git = git || {};
	const currentDirty = new Set((git.dirty || []).map(dirtyPathFromStatusLine).filter(Boolean));
	const filterLine = (line) => {
		const paths = runtimeDirtyPathsFromDoctorLine(line);
		if (!paths.length && currentDirty.size === 0 && /runtime source dirty|dirty\/untracked/i.test(String(line || ""))) return false;
		return !paths.length || paths.some((p) => currentDirty.has(p));
	};
	const warn = (doctor.warn || []).filter(filterLine);
	const key = (doctor.key || []).filter(filterLine);
	if (warn.length === (doctor.warn || []).length && key.length === (doctor.key || []).length) return doctor;
	return {
		...doctor,
		warn,
		key,
		healthy: !doctor.active && warn.length === 0,
		stale_runtime_dirty_suppressed: true,
	};
}

function providerStateFromHuntLog() {
  // Bounded tail read: grow the window only until a provider-state line is inside it.
  const isState = (l) => /^\[provider-state\]/i.test(l);
  const line = readLogTailLines(path.join(ROOT, "hunt.log"), { until: (ls) => ls.some(isState) }).reverse().find(isState) || "";
  const m = line.match(/\bproviders=([^,\s|]+)/);
  return {
    line: clip(line, 260),
    providers: m ? `providers=${m[1]}` : "",
  };
}

function liveWorkItemFromProcessLine(line = "") {
  const text = String(line || "");
  const execute = text.match(/\byield-plan\s+execute\b.*?\s-kind\s+([^\s]+).*?\s-lead\s+([^\s]+)/);
  if (execute) {
    return {
      kind: "yield-plan execute",
      execute_kind: execute[1],
      lead: execute[2],
      line: clip(text, 260),
    };
  }
  if (/\byield-plan\s+next\b/.test(text)) {
    const limit = text.match(/\s-n\s+([^\s]+)/)?.[1] || "";
    return {
      kind: "yield-plan next",
      lead: limit ? `queue n=${limit}` : "queue",
      line: clip(text, 260),
    };
  }
  const model = text.match(/\b(codex|claude|kimi)(?:\s|$)/i);
  if (model && /\s--cd\s+\S*appleworm\b/.test(text)) {
    const modelName = text.match(/\s--model\s+([^\s]+)/)?.[1] || "";
    return {
      kind: `model ${model[1].toLowerCase()}`,
      lead: modelName || "worker",
      line: clip(text, 260),
    };
  }
  return { kind: "yield-plan", lead: "", line: clip(text, 260) };
}

function liveHunterProcessState() {
  const ps = lines(sh("ps", ["ax", "-o", "pid=,etime=,command="], { timeout: 5000 }));
  const hunterRows = ps.filter((line) => /\bnode\s+(?:\S+\/)?runner\/hunt-(?:orchestrator|claude)\.mjs\b/.test(line));
  const yieldRows = ps.filter((line) => /\bbin\/appleworm-mem\s+yield-plan\s+(?:execute|next|-kind)\b/.test(line));
  const modelRows = ps.filter((line) => /\b(?:codex|claude|kimi)(?:\s|$)/i.test(line) && /\s--cd\s+\S*appleworm\b/.test(line));
  const workRows = [...yieldRows, ...modelRows];
  const activeWorkItems = [];
  const seen = new Set();
  for (const line of workRows) {
    const item = liveWorkItemFromProcessLine(line);
    const key = `${item.kind}\0${item.execute_kind || ""}\0${item.lead || item.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    activeWorkItems.push(item);
  }
  return {
    active: hunterRows.length,
    active_work: workRows.length,
    active_work_items: activeWorkItems.slice(0, 8),
    line: clip([...hunterRows, ...workRows].join("; "), 260),
  };
}

// The `providers=claude:ok` token comes from a CLI probe that runs in a different environment than the
// hunt job, so it stayed "ok" for 10 days (2026-12-03..13) while every real hunter call exited 127.
// Override it with the real outcome: a provider whose last `minCalls` hunter provider_call/completed
// rows all failed (newest within `maxAgeSec`) is shown as `failing(<failure_class>/<exit_code>)`.
// Bounded tail read only; hunt_events.jsonl is multi-GB.
function hunterProviderFailures(opts = {}) {
  const out = {};
  try {
    const { file = path.join(ROOT, "data", "hunt_events.jsonl"), nowUnix = Math.floor(Date.now() / 1000), minCalls = 10, maxAgeSec = 6 * 3600, tailBytes = 16 * 1024 * 1024 } = opts;
    const fd = fs.openSync(file, "r");
    let text = "";
    try {
      const size = fs.fstatSync(fd).size;
      const len = Math.min(size, tailBytes);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      text = buf.toString("utf8");
      if (size > len) text = text.slice(text.indexOf("\n") + 1);
    } finally {
      fs.closeSync(fd);
    }
    const byProvider = new Map();
    for (const line of text.split("\n")) {
      if (!line.includes("provider_call/completed")) continue;
      let ev;
      try { ev = JSON.parse(line); } catch { continue; }
      const p = ev && ev.payload;
      if (!ev || ev.type !== "provider_call/completed" || !p || p.role !== "hunter" || !p.provider) continue;
      if (p.status !== "ok" && p.status !== "error") continue;
      if (!byProvider.has(p.provider)) byProvider.set(p.provider, []);
      byProvider.get(p.provider).push({ unix: Number(ev.unix) || 0, ok: p.status === "ok", cls: String(p.failure_class || "error"), code: p.exit_code ?? "?" });
    }
    for (const [provider, rows] of byProvider) {
      const recent = rows.slice(-minCalls);
      if (recent.length < minCalls || recent.some((r) => r.ok)) continue;
      if (nowUnix - recent[recent.length - 1].unix > maxAgeSec) continue;
      const last = recent[recent.length - 1];
      out[provider] = `${last.cls}/${last.code}`;
    }
  } catch {
    return {};
  }
  return out;
}

function applyProviderFailures(providers, failures) {
  let text = String(providers || "");
  for (const [provider, why] of Object.entries(failures || {})) {
    text = text.replace(new RegExp(`\\b${provider.replace(/[^A-Za-z0-9_-]/g, "")}:ok\\b`), `${provider}:failing(${why})`);
  }
  return text;
}

function lastDigestLine() {
  const isDigest = (l) => /^\[digest\s+/i.test(l);
  const ds = readLogTailLines(path.join(ROOT, "hunt.log"), { until: (ls) => ls.some(isDigest) }).filter(isDigest);
  return ds.at(-1) || "";
}

function lastDigest({ processState = liveHunterProcessState(), providerState = providerStateFromHuntLog() } = {}) {
  const line = lastDigestLine();
  const m = line.match(/^\[digest\s+(\d+)m[^\]]*\]\s+(\d+)\s+completed cycles,\s+active=(\d+),\s+launched=(\d+).*?(providers=[^,|]+)/);
  return {
    line: clip(line || processState.line || providerState.line, 260),
    window_min: m ? Number(m[1]) : 0,
    cycles_window: m ? Number(m[2]) : 0,
    active: Math.max(m ? Number(m[3]) : 0, Number(processState.active || 0)),
    active_work: Number(processState.active_work || 0),
    active_work_items: Array.isArray(processState.active_work_items) ? processState.active_work_items : [],
    run_total: m ? Number(m[4]) : 0,
    providers: applyProviderFailures(m ? m[5] : providerState.providers, hunterProviderFailures()),
  };
}

const YIELD_QUEUE_TIMEOUT_MS = Number(process.env.APPLEWORM_STATUS_YIELD_QUEUE_TIMEOUT_MS || 60000);
const STATUS_DISPLAY_QUEUE_TIMEOUT_MS = Number(process.env.APPLEWORM_STATUS_DISPLAY_QUEUE_TIMEOUT_MS || 30000);
const STATUS_PIPELINE_DISPLAY_QUEUE_LIMIT = 24;
const STATUS_PIPELINE_ESCALATION_LIMIT = 24;
const STATUS_PIPELINE_ESCALATION_HARDWARE_LIMIT = 16;
const STATUS_PIPELINE_ESCALATION_HW_STUCK_THRESHOLD = 20;
function normalizeYieldQueueRow(r = {}) {
  const target = r.lead_key || r.package_dir || r.target || "";
  const displayNext = clip(r.next || r.next_command || "", 160);
  const rawNextCommand = String(r.next_command || r.next || "").trim();
  const nextCommand = rawNextCommand.length <= 320 ? rawNextCommand : "";
  return {
    kind: r.kind || "row",
    priority: Number(r.priority || 0),
    target,
    lead_key: r.lead_key || "",
    related_lead_keys: Array.isArray(r.related_lead_keys) ? r.related_lead_keys.map((x) => String(x)).filter(Boolean).slice(0, 12) : [],
    cue_id: r.cue_id || "",
    vicinity: r.vicinity || "",
    package_dir: r.package_dir || "",
    skill: r.skill || "",
    chain_probability: Number(r.chain_probability || 0),
    confirmation_debt: Number(r.confirmation_debt || 0),
    next: displayNext,
    next_command: nextCommand && nextCommand !== displayNext ? nextCommand : "",
		required_artifact: clip(r.required_artifact || "", 160),
		reject_if: clip(r.reject_if || "", 160),
		status: r.status || "",
		status_substatus: r.status_substatus || "",
		status_note: clip(r.status_note || "", 220),
		failure_class: clip(r.failure_class || "", 80),
		failure_subtype: clip(r.failure_subtype || "", 80),
		next_action: clip(r.next_action || "", 80),
		blocker_class: clip(r.blocker_class || "", 80),
		blocker_codes: Array.isArray(r.blocker_codes) ? r.blocker_codes.map((x) => clip(String(x), 80)).filter(Boolean).slice(0, 16) : [],
		owner: clip(r.owner || "", 80),
		missing_artifact: clip(r.missing_artifact || "", 180),
		unlock_condition: clip(r.unlock_condition || "", 180),
		last_failed_step: clip(r.last_failed_step || "", 180),
		next_unblock_command: clip(r.next_unblock_command || "", 180),
		blockers: Array.isArray(r.blockers) ? r.blockers.map((x) => clip(String(x), 260)).filter(Boolean).slice(0, 12) : [],
		raw: clip(`${r.kind || "row"} ${target}`, 260),
	};
}

function escalationIdentity(row = {}) {
  return String(row.lead || row.lead_key || row.target || row.id || "").trim();
}

function normalizeEscalationRow(r = {}) {
  return {
    lead: escalationIdentity(r),
    stage: r.stage || "",
    attempts: Number(r.attempts || 0),
    since_progress: Number(r.since_progress ?? r.attempts_since_progress ?? 0),
    last_progress_unix: Number(r.last_progress_unix || 0),
    last_attempt_unix: Number(r.last_attempt_unix || 0),
    hardware_gated: Boolean(r.hardware_gated),
    hardware_label: clip(r.hardware_label || "", 120),
    hardware_synthesis: clip(r.hardware_synthesis || "", 180),
    pre_target_blocked: Boolean(r.pre_target_blocked),
    pre_target_blocked_set: Boolean(r.pre_target_blocked_set),
    package_status: clip(r.package_status || "", 80),
    next: clip(r.next || r.next_mutation || "", 180),
  };
}

function compactStatusEscalations(pipeline = {}) {
  const rows = Array.isArray(pipeline.escalations) ? pipeline.escalations : [];
  const display = rows.slice(0, STATUS_PIPELINE_ESCALATION_LIMIT);
  const seen = new Set(display.map(escalationIdentity).filter(Boolean));
  const stuckHardware = rows
    .filter((r) => Boolean(r.hardware_gated) && Number(r.since_progress ?? r.attempts_since_progress ?? 0) >= STATUS_PIPELINE_ESCALATION_HW_STUCK_THRESHOLD)
    .filter((r) => {
      const key = escalationIdentity(r);
      if (!key || seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .slice(0, STATUS_PIPELINE_ESCALATION_HARDWARE_LIMIT);
  const compact = [...display, ...stuckHardware].map(normalizeEscalationRow);
  return {
    rows: compact,
    full_count: rows.length,
    omitted: Math.max(0, rows.length - compact.length),
    stuck_hardware_included: stuckHardware.length,
  };
}

function yieldQueueSnapshot({ autonomous = false, n = 8, timeout = YIELD_QUEUE_TIMEOUT_MS } = {}) {
  const args = ["yield-plan", "next", "-json", "-n", String(n), "-package-root", "submissions"];
  if (autonomous) args.push("-autonomous");
  try {
    const out = execFileSync(MEM, args, {
      cwd: ROOT,
      encoding: "utf8",
      timeout,
      stdio: ["ignore", "pipe", "pipe"],
      env: autonomous
        ? { ...process.env, APPLEWORM_YIELD_NEXT_DEADLINE_MS: String(Math.max(1000, Number(timeout) - 10000)) }
        : process.env,
    }).trim();
    const parsed = parseJson(out, null);
    if (!Array.isArray(parsed)) {
      return { ok: false, rows: [], error: "yield-plan returned non-json/non-array output", args, timeout_ms: timeout };
    }
    return { ok: true, rows: parsed.slice(0, n).map(normalizeYieldQueueRow), error: "", args, timeout_ms: timeout };
  } catch (e) {
    const detail = e.code === "ETIMEDOUT" ? `timed out after ${timeout}ms` : (e.stderr || e.stdout || e.message || e);
    return { ok: false, rows: [], error: clip(detail, 260), args, timeout_ms: timeout };
	}
}

function displayQueueSnapshotFromPipeline(pipeline = {}, n = 8) {
  const embedded = Array.isArray(pipeline?.yield_queue_display) ? pipeline.yield_queue_display : null;
  if (!embedded) {
    return { ok: false, rows: [], error: "pipeline yield_queue_display unavailable", source: "pipeline.yield_queue_display" };
  }
  const totalRaw = Number(pipeline.yield_queue_display_total);
  const total = Number.isFinite(totalRaw) ? totalRaw : embedded.length;
  const omittedRaw = Number(pipeline.yield_queue_display_omitted);
  const omitted = Number.isFinite(omittedRaw) ? omittedRaw : Math.max(0, total - embedded.length);
  const rows = embedded.slice(0, n).map(normalizeYieldQueueRow);
  const ok = rows.length > 0 || total === 0;
  return {
    ok,
    rows,
    error: ok ? "" : "pipeline yield_queue_display empty while total indicates rows",
    source: "pipeline.yield_queue_display",
    total,
    omitted,
  };
}

function statusDisplayQueueSnapshot(pipeline = {}, n = 8) {
  const embedded = displayQueueSnapshotFromPipeline(pipeline, n);
  if (pipeline?.status_snapshot_stale) {
    if (embedded.ok || embedded.rows.length) {
      const reason = pipeline.status_snapshot_stale_reason
        ? `stale pipeline snapshot: ${pipeline.status_snapshot_stale_reason}`
        : "stale pipeline snapshot";
      return {
        ...embedded,
        ok: false,
        source: "pipeline.yield_queue_display.stale",
        error: reason,
        fallback_reason: reason,
        stale_pipeline_display_count: embedded.rows.length,
      };
    }
    const fallback = yieldQueueSnapshot({ autonomous: true, n, timeout: STATUS_DISPLAY_QUEUE_TIMEOUT_MS });
    return {
      ...fallback,
      source: "yield-plan-fallback-stale-pipeline",
      fallback_reason: pipeline.status_snapshot_stale_reason
        ? `stale pipeline snapshot: ${pipeline.status_snapshot_stale_reason}`
        : "stale pipeline snapshot",
      stale_pipeline_display_count: embedded.rows.length,
    };
  }
  if (embedded.ok || Array.isArray(pipeline?.yield_queue_display)) return embedded;
  const fallback = yieldQueueSnapshot({ autonomous: true, n });
  return {
    ...fallback,
    source: "yield-plan-fallback",
    fallback_reason: embedded.error,
  };
}

function displayQueueFromRows(rows, n = 8) {
  return (rows || []).filter((r) => r.kind !== QUEUE_KIND.PACKAGE_READY).slice(0, n);
}

function compactStatusPipeline(pipeline = {}) {
  const fullCount = pipelineQueueRowCount(pipeline);
  const fullDisplayRows = Array.isArray(pipeline.yield_queue_display)
    ? pipeline.yield_queue_display
    : (Array.isArray(pipeline.yield_queue) ? pipeline.yield_queue.slice(0, 80).map(normalizeYieldQueueRow) : []);
  const displayTotalRaw = Number(pipeline.yield_queue_display_total);
  const displayTotal = Number.isFinite(displayTotalRaw) ? displayTotalRaw : fullDisplayRows.length;
  const displayRows = fullDisplayRows.slice(0, STATUS_PIPELINE_DISPLAY_QUEUE_LIMIT);
  const displayOmitted = Math.max(0, displayTotal - displayRows.length);
  const escalations = compactStatusEscalations(pipeline);
  const { yield_queue: _fullQueue, escalations: _fullEscalations, ...rest } = pipeline;
  return {
    ...rest,
    escalations: escalations.rows,
    escalations_full_count: escalations.full_count,
    escalations_omitted: escalations.omitted,
    escalations_stuck_hardware_included: escalations.stuck_hardware_included,
    escalations_compacted: true,
    yield_queue_display: displayRows,
    yield_queue_display_total: displayTotal,
    yield_queue_display_omitted: displayOmitted,
    yield_queue_full_count: fullCount,
    yield_queue_compacted: true,
    yield_queue_compacted_from: Array.isArray(pipeline.yield_queue_display) ? "yield_queue_display" : "yield_queue_slice",
  };
}

function packageHandoffSnapshotFromPipeline(pipeline = {}, displayRows = []) {
  if (pipeline?.status_snapshot_stale) {
    const reason = pipeline.status_snapshot_stale_reason
      ? `stale pipeline snapshot: ${pipeline.status_snapshot_stale_reason}`
      : "stale pipeline snapshot";
    return { ok: false, rows: [], error: reason, source: "pipeline.yield_queue.stale" };
  }
  const raw = Array.isArray(pipeline?.yield_queue) ? pipeline.yield_queue : null;
  if (!raw) {
    return { ok: false, rows: [], error: "pipeline yield_queue unavailable", source: "pipeline.yield_queue" };
  }
  const rows = raw.map(normalizeYieldQueueRow);
  const displayHasRows = Array.isArray(displayRows) && displayRows.length > 0;
  const ok = rows.length > 0 || !displayHasRows;
  return {
    ok,
    rows,
    error: ok ? "" : "pipeline yield_queue empty while display queue has rows",
    source: "pipeline.yield_queue",
  };
}

const PACKAGE_STATUS_FILE = "PACKAGE_STATUS.json";
const PACKAGE_STATUS_JSON_FILE = "PACKAGE_STATUS.json";
const QUEUE_KIND = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.QUEUE_KIND || SHARED_QUEUE_KIND;
const PACKAGE_STATUS_ORDER = ["submit-ready", "triage-ready", "gated-review", "hold", "follow-up-evidence", "addendum-ready", "sent", "suppressed", "draft", "not-ready", "quarantined"];
const PACKAGE_CONVERSION_REPAIR_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_CONVERSION_REPAIR_KINDS || SHARED_PACKAGE_CONVERSION_REPAIR_KINDS;
const PACKAGE_READY_BLOCKING_KINDS = globalThis.__APPLEWORM_TEST_QUEUE_KINDS?.PACKAGE_READY_BLOCKING_KINDS || SHARED_PACKAGE_READY_BLOCKING_KINDS;
const TERMINAL_PACKAGE_STATUSES = new Set(["sent", "suppressed", "duplicate-sent", "duplicate-suppressed"]);
const LIFECYCLE_QUIET_PACKAGE_STATUSES = new Set(["follow-up-evidence", "addendum-ready"]);
const QUIET_PACKAGE_STATUSES = new Set([...TERMINAL_PACKAGE_STATUSES, ...LIFECYCLE_QUIET_PACKAGE_STATUSES, "hold"]);
function canonicalPackageStatus(raw) {
  const s = String(raw || "").trim().toLowerCase().replace(/[_\s]+/g, "-");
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
    case "triage-ready":
    case "review-ready":
      return "triage-ready";
    case "gated":
    case "gated-review":
    case "blocked":
      return "gated-review";
    case "sent":
    case "submitted":
    case "apple-submitted":
      return "sent";
    case "duplicate-sent":
    case "duplicate-submitted":
      return "duplicate-sent";
    case "duplicate-suppressed":
      return "duplicate-suppressed";
    case "quarantine":
    case "quarantined":
      return "quarantined";
    case "follow-up":
    case "followup":
    case "follow-up-evidence":
      return "follow-up-evidence";
    case "addendum":
    case "addendum-ready":
      return "addendum-ready";
    case "draft":
    case "hold":
    case "not-ready":
    case "suppressed":
      return s;
    default:
      return "";
  }
}

function packageStatusFile(dir) {
  try {
    const rec = JSON.parse(fs.readFileSync(path.join(dir, PACKAGE_STATUS_JSON_FILE), "utf8"));
    const status = canonicalPackageStatus(rec?.status || "");
    if (status) {
      return {
        status,
        note: String(rec?.note || "").trim(),
        blocker_class: String(rec?.blocker_class || "").trim().toLowerCase(),
        owner: String(rec?.owner || "").trim().toLowerCase(),
        next_action: String(rec?.next_action || "").trim(),
        base_package: String(rec?.base_package || "").trim(),
        source: PACKAGE_STATUS_JSON_FILE,
      };
    }
  } catch {}
  return null;
}

function autonomousPackageRepairStatus(row = {}) {
  if (TERMINAL_PACKAGE_STATUSES.has(canonicalPackageStatus(row.status))) return false;
  const owner = String(row.owner || "").trim().toLowerCase();
  const blocker = String(row.blocker_class || "").trim().toLowerCase();
  return owner === "autonomous" && ["repackage-needed", "package-lint"].includes(blocker);
}

function autonomousPackageConversionStatus(row = {}) {
  const status = canonicalPackageStatus(row.status);
  if (TERMINAL_PACKAGE_STATUSES.has(status)) return false;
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

function submitReadyHumanPackageHandoffRow(row = {}) {
  const status = canonicalPackageStatus(row.status);
  if (status === "submit-ready") return !packageConversionRepairRow(row);
  if (status === "hold" || status === "gated-review") {
    const owner = String(row.owner || "").trim().toLowerCase();
    return owner === "operator" || owner === "external";
  }
  return false;
}

function operatorGatedReview(row = {}) {
  const owner = String(row.owner || "").trim().toLowerCase();
  return canonicalPackageStatus(row.status) === "gated-review" && (owner === "operator" || owner === "external");
}

function packageQueuePath(row = {}) {
  return String(row.package_dir || row.target || row.lead_key || "").trim();
}

function packagePathInQuarantine(raw = "") {
  const normalized = String(raw || "").trim().replaceAll("\\", "/").replace(/\/+$/, "");
  if (!normalized) return false;
  const relative = path.isAbsolute(normalized) ? path.relative(ROOT, normalized).replaceAll("\\", "/") : normalized;
  const parts = relative.split("/").filter(Boolean);
  for (let i = 0; i < parts.length - 1; i++) {
    if (parts[i] === "submissions" && parts[i + 1] === "quarantine") return true;
  }
  return false;
}

function packageRowHasSubmissionPath(row = {}) {
  const normalized = packageQueuePath(row).replaceAll("\\", "/").replace(/\/+$/, "");
  if (!normalized) return false;
  const relative = path.isAbsolute(normalized) ? path.relative(ROOT, normalized).replaceAll("\\", "/") : normalized.replace(/^\.\//, "");
  return relative === "submissions" || relative.startsWith("submissions/");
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
  if (packageStatusIsQuiet(canonicalStatus)) return !autonomousPackageRepairStatus(row) && !autonomousPackageConversionStatus(row) && !packageConversionRepairRow(row);
  return false;
}

function packageRowHasQuietStatus(row = {}) {
  return packageRowQuietStatus(row, row.status) || packageRowQuietStatus(row, row.status_substatus);
}

function packageStatusSummary(counts) {
  const parts = [];
  for (const status of PACKAGE_STATUS_ORDER) {
    const n = Number(counts[status] || 0);
    if (n > 0) parts.push(`${status}=${n}`);
  }
  for (const status of Object.keys(counts).sort()) {
    if (!PACKAGE_STATUS_ORDER.includes(status) && Number(counts[status] || 0) > 0) {
      parts.push(`${status}=${counts[status]}`);
    }
  }
  return parts.join(" ");
}

function packageLintOK(dir) {
	const out = sh(MEM, ["package-lint", "-dir", dir], { timeout: 20000 });
	return /^package-lint:\s*OK\b/m.test(out);
}

function packageQueueDir(row = {}) {
  const raw = packageQueuePath(row);
  if (!raw) return "";
  return path.isAbsolute(raw) ? raw : path.resolve(ROOT, raw);
}

const PACKAGE_IDENTITY_STOPWORDS = new Set([
  "app",
  "apple",
  "com",
  "data",
  "evidence",
  "package",
  "poc",
  "ready",
  "report",
  "sent",
  "status",
  "submission",
  "submissions",
  "submit",
  "txt",
  "zip",
]);
const PACKAGE_IDENTITY_TOKEN_OVERLAP = 3;
const packageManifestIdentityCache = new Map();

function compactIdentityKey(raw) {
  return String(raw || "").toLowerCase().replace(/[^a-z0-9]+/g, "");
}

function packageIdentityTokens(raw) {
  return String(raw || "")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .map((x) => x.trim())
    .filter((x) => x.length >= 3 && !PACKAGE_IDENTITY_STOPWORDS.has(x));
}

function newPackageIdentity() {
  return { exact: new Set(), tokens: new Set() };
}

function addPackageIdentityRaw(identity, raw) {
  raw = String(raw || "").trim();
  if (!raw) return;
  const values = [raw];
  const cleanPath = raw.replace(/\/+$/, "");
  const base = path.basename(cleanPath);
  if (base && base !== raw) values.push(base);
  if (base) values.push(path.join("submissions", base));
  for (const value of values) {
    const low = String(value || "").trim().toLowerCase();
    if (!low) continue;
    identity.exact.add(low);
    const compact = compactIdentityKey(low);
    if (compact) identity.exact.add(compact);
    const idPrefix = low.match(/^(\d{7,})[-_]/);
    if (idPrefix) identity.exact.add(idPrefix[1]);
    for (const token of packageIdentityTokens(low)) identity.tokens.add(token);
  }
}

function manifestFieldValue(line, field) {
  const m = String(line || "").match(new RegExp(`\\b${field}=([\\s\\S]*?)(?=\\s+[a-z_]+\\s*=|$)`, "i"));
  return m ? m[1].trim() : "";
}

function addPackageManifestIdentity(identity, dir) {
  dir = String(dir || "").trim();
  if (!dir) return;
  const abs = path.isAbsolute(dir) ? dir : path.resolve(ROOT, dir);
  let cached = packageManifestIdentityCache.get(abs);
  if (!cached) {
    cached = [];
    try {
      const raw = fs.readFileSync(path.join(abs, "EVIDENCE_MANIFEST.txt"), "utf8");
      const first = raw.split(/\r?\n/, 1)[0] || "";
      for (const field of ["lead", "lead_key", "surface", "strategy", "target", "victim", "service", "bundle"]) {
        const value = manifestFieldValue(first, field);
        if (value) cached.push(value);
      }
    } catch {}
    packageManifestIdentityCache.set(abs, cached);
  }
  for (const value of cached) addPackageIdentityRaw(identity, value);
}

function packageIdentityFromRow(row = {}) {
  const identity = newPackageIdentity();
  for (const raw of [row.name, row.target, row.package_dir, row.lead_key, row.cue_id, row.vicinity]) {
    addPackageIdentityRaw(identity, raw);
  }
  if (Array.isArray(row.related_lead_keys)) {
    for (const raw of row.related_lead_keys) addPackageIdentityRaw(identity, raw);
  }
  const rawPackage = String(row.raw || "").match(/\bpackage=([^ ]+)/);
  if (rawPackage) addPackageIdentityRaw(identity, rawPackage[1]);
  const dir = String(row.dir || row.package_dir || row.target || "").trim();
  if (dir) addPackageManifestIdentity(identity, dir);
  return identity;
}

function packageIdentityMatches(left, right) {
  if (packageIdentityExactMatches(left, right)) return true;
  let overlap = 0;
  for (const token of left.tokens) {
    if (right.tokens.has(token)) overlap++;
    if (overlap >= PACKAGE_IDENTITY_TOKEN_OVERLAP) return true;
  }
  return false;
}

function packageIdentityExactMatches(left, right) {
  for (const key of left.exact) {
    if (right.exact.has(key)) return true;
  }
  return false;
}

function packageReadyBlockedByQueue(pkg, queue = []) {
  const readyIdentity = typeof pkg === "string" ? packageIdentityFromRow({ name: pkg }) : packageIdentityFromRow(pkg);
  if (readyIdentity.exact.size === 0) return true;
  return (Array.isArray(queue) ? queue : []).some((row) => {
    if (!PACKAGE_READY_BLOCKING_KINDS.has(String(row.kind || ""))) return false;
    if (packagePathInQuarantine(packageQueuePath(row))) return false;
    if (operatorGatedReview(row)) return false;
    if (submitReadyHumanPackageHandoffRow(row)) return false;
    if (packageRowHasQuietStatus(row)) return false;
    return packageIdentityExactMatches(readyIdentity, packageIdentityFromRow(row));
  });
}

function hasStructuredHoldReason(row = {}) {
  return Boolean(
    String(row.note || "").trim()
    || String(row.blocker_class || "").trim()
    || String(row.next_action || "").trim()
  );
}

function packageNeedsHumanAction(row = {}) {
  const status = canonicalPackageStatus(row.status);
  if (["triage-ready", "gated-review"].includes(status)) return true;
  if (status === "hold") return !hasStructuredHoldReason(row);
  return false;
}

function activeDigestPackageBlocker(row = {}) {
  return PACKAGE_READY_BLOCKING_KINDS.has(String(row.kind || ""))
    && packageRowHasSubmissionPath(row)
    && !packagePathInQuarantine(packageQueuePath(row))
    && !operatorGatedReview(row)
    && !submitReadyHumanPackageHandoffRow(row)
    && !packageRowHasQuietStatus(row);
}

function escalationQueue() {
  const rows = parseJson(sh(MEM, ["escalate-list", "-status", "open"], { timeout: 15000 }), []);
  return (Array.isArray(rows) ? rows : []).map((r) => ({
    lead: r.lead_key || "",
    stage: r.stage || "",
    attempts: Number(r.attempts || 0),
    since_progress: Number(r.attempts_since_progress || 0),
    next: clip(r.next_mutation || "", 180),
  })).sort((a, b) => b.since_progress - a.since_progress);
}

function submissionInbox(handoffQueue = [], opts = {}) {
  const handoffComplete = opts.handoffComplete !== false;
  const root = path.join(ROOT, "submissions");
  let dirs = [];
  try {
    dirs = fs.readdirSync(root, { withFileTypes: true })
      .filter((d) => d.isDirectory() && d.name !== "quarantine")
      .map((d) => {
        const p = path.join(root, d.name);
        let st = null;
        try { st = fs.statSync(p); } catch {}
        return { name: d.name, mtime: st ? Math.floor(st.mtimeMs / 1000) : 0 };
      })
      .sort((a, b) => b.mtime - a.mtime);
  } catch {}
  const statusCounts = {};
  const statusRows = [];
  for (const row of dirs) {
    const dir = path.join(root, row.name);
    const info = packageStatusFile(dir);
    if (!info) continue;
    statusCounts[info.status] = (statusCounts[info.status] || 0) + 1;
    statusRows.push({
      name: row.name,
      dir,
      package_dir: dir,
      status: info.status,
      note: clip(info.note || "", 140),
      blocker_class: info.blocker_class || "",
      owner: info.owner || "",
      next_action: info.next_action || "",
      base_package: info.base_package || "",
      source: info.source || PACKAGE_STATUS_FILE,
    });
  }
  let quarantine = 0;
  try {
    quarantine = fs.readdirSync(path.join(root, "quarantine"), { withFileTypes: true }).filter((d) => d.isDirectory()).length;
  } catch {}
	const blockers = handoffComplete ? handoffQueue.filter(activeDigestPackageBlocker) : [];
	const queueReady = handoffComplete ? handoffQueue.filter((r) => r.kind === QUEUE_KIND.PACKAGE_READY && packageLintOK(packageQueueDir(r)) && !packageReadyBlockedByQueue(r, handoffQueue)) : [];
	const readyNames = new Set(queueReady.map((r) => path.basename(String(r.target || r.package_dir || "").trim())).filter(Boolean));
	const statusReadyCandidates = [];
	if (handoffComplete) {
		for (const row of statusRows) {
			if (!OPERATOR_READY_PACKAGE_STATUSES.has(row.status) || readyNames.has(row.name) || packageReadyBlockedByQueue(row, handoffQueue)) continue;
			const dir = row.dir;
			if (!packageLintOK(dir)) continue;
			statusReadyCandidates.push({
		kind: QUEUE_KIND.PACKAGE_READY,
				status: row.status,
				base_package: row.base_package || "",
				priority: 0,
				target: path.join("submissions", row.name),
				next: `./bin/appleworm-mem package-status -dir ${path.join("submissions", row.name)} -status sent -note OE...`,
				raw: `package-ready package=${path.join("submissions", row.name)} source=PACKAGE_STATUS.json`,
			});
		}
	} else {
		for (const row of statusRows) {
			if (!OPERATOR_READY_PACKAGE_STATUSES.has(row.status)) continue;
			const dir = row.dir;
			if (!packageLintOK(dir)) continue;
			statusReadyCandidates.push({
		kind: QUEUE_KIND.PACKAGE_READY,
				status: row.status,
				base_package: row.base_package || "",
				priority: 0,
				target: path.join("submissions", row.name),
				next: `./bin/appleworm-mem package-status -dir ${path.join("submissions", row.name)} -status sent -note OE...`,
				raw: `package-ready package=${path.join("submissions", row.name)} source=PACKAGE_STATUS.json handoff=unavailable`,
			});
		}
	}
  // Human-action-required packages: triage-ready / gated-review still need the operator's
  // red-team sign-off + portal upload. A hold with a concrete reason is intentionally quiet.
  const humanAction = [];
  for (const row of statusRows) {
    if (!packageNeedsHumanAction(row)) continue;
    if (autonomousPackageRepairStatus(row)) continue;
    humanAction.push({
      name: row.name,
      status: row.status,
      target: path.join("submissions", row.name),
      note: row.note || "",
      blocker_class: row.blocker_class || "",
      owner: row.owner || "",
      lint_ok: packageLintOK(row.dir),
    });
  }
	const statusReady = handoffComplete ? statusReadyCandidates : [];
	const hiddenReady = handoffComplete ? [] : statusReadyCandidates;
	const ready = [...queueReady, ...statusReady];
	return {
    total: dirs.length,
    quarantine,
    recent: dirs.slice(0, 6),
		blockers,
		package_ready: ready,
		package_ready_hidden: hiddenReady,
		package_ready_hidden_count: hiddenReady.length,
		human_action: humanAction,
    package_queue_complete: handoffComplete,
    package_queue_error: handoffComplete ? "" : clip(opts.handoffError || "package handoff queue unavailable", 260),
    status_counts: statusCounts,
    status_summary: packageStatusSummary(statusCounts),
    status_rows: statusRows.slice(0, 12),
  };
}

function variantStatus() {
  const running = lines(sh("ps", ["ax", "-o", "pid=,etime=,command="], { timeout: 5000 })).filter(variantWorkerProcessLine);
  const log = variantRefreshLines();
  const rawLastLog = log.at(-1) || "";
  const lastLog = displayVariantRefreshLine(rawLastLog, mlxStatusDetail());
  const countFiles = (dirs) => Number(sh("bash", ["-lc", `find ${dirs} -type f 2>/dev/null | wc -l`])) || 0;
  const files = {
    total: countFiles("work/variant-diff work/variant-diff-ios work/variant-diff-ipados data/intel"),
    macos: countFiles("work/variant-diff data/intel/macos_variant_targets.json"),
    ios: countFiles("work/variant-diff-ios data/intel/ios_variant_targets.json"),
    ipados: countFiles("work/variant-diff-ipados data/intel/ipados_variant_targets.json"),
  };
  return { running, last_log: clip(lastLog, 240), last_log_raw: clip(rawLastLog, 240), last_log_superseded: Boolean(rawLastLog && lastLog !== rawLastLog), files };
}

function mlxStatus() {
  const server = sh("bash", ["scripts/mlx-server.sh", "status"], { timeout: 20000 }) || "unknown";
  const detail = mlxStatusDetail();
  const pg = Number(sh("sysctl", ["-n", "hw.pagesize"], { timeout: 5000 })) || 16384;
  const vm = sh("vm_stat", [], { timeout: 5000 });
  const free = Number((vm.match(/Pages free:\s+(\d+)/) || [0, 0])[1]) || 0;
  const inactive = Number((vm.match(/Pages inactive:\s+(\d+)/) || [0, 0])[1]) || 0;
  const freeGB = ((free + inactive) * pg / 1e9).toFixed(0);
  const swap = sh("sysctl", ["-n", "vm.swapusage"], { timeout: 5000 });
  const swapMB = Number((swap.match(/used = ([0-9.]+)M/) || [0, 0])[1]) || 0;
  const out = lines(read("logs/mlx-ondemand.out"));
  const err = lines(read("logs/mlx-ondemand.err"));
  const recent = out.filter((l) => {
    const m = l.match(/\[(?:mlx-ondemand)\]\s+([0-9T:.-]+Z)/);
    if (!m) return false;
    const t = Date.parse(m[1]);
    return Number.isFinite(t) && (Date.now() - t) <= 60 * 60 * 1000;
  });
  const attempts = recent.filter((l) => /recon class=|recon note:|recon note skipped:/.test(l));
  const notes = [];
  const dir = path.join(ROOT, "data", "learning", "mlx-recon");
  try {
    for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".jsonl"))) {
      for (const line of lines(fs.readFileSync(path.join(dir, f), "utf8"))) {
        const o = parseJson(line, null);
        if (!o || !o.unix || now - Number(o.unix) > 3600) continue;
        if (!String(o.summary || "").trim() && !o.escalation) continue;
        notes.push({ class: o.class || f.replace(/\.jsonl$/, ""), status: o.status || "", turns: o.turns || 0, profile: o.profile || "", model: o.model || "", summary: clip(o.summary || o.escalation || "", 180) });
      }
    }
  } catch {}
  return {
    server,
    detail,
    memory: { freeGB: Number(freeGB), swapMB },
    attempts_1h: attempts.length,
    useful_notes_1h: notes.length,
    errors_1h: recent.filter((l) => / -> error|tick error|server .*error/i.test(l)).length,
    skipped_empty_1h: recent.filter((l) => /recon note skipped:/.test(l)).length,
    notes: notes.slice(-5),
    stderr_tail: err.slice(-3).map((l) => clip(l, 200)),
  };
}

function ignoredInbox() {
  const rows = parseJson(sh(MEM, ["ignored-list", "-n", "8"], { timeout: 15000 }), []);
  return Array.isArray(rows) ? rows.map((r) => ({ surface: r.surface || "", strategy: r.strategy || "", reason: clip(r.reason || "", 120) })) : [];
}

function statMtimeMs(file) {
  try {
    return fs.statSync(path.isAbsolute(file) ? file : path.join(ROOT, file)).mtimeMs;
  } catch {
    return 0;
  }
}

function pipelineSnapshotDependencyMtimeMs() {
  return Math.max(
    statMtimeMs(MEM),
    statMtimeMs("runner/status-digest.mjs"),
    statMtimeMs("runner/pipeline-metrics.mjs"),
    statMtimeMs("runner/queue-kinds.mjs"),
  );
}

function staleSafePipelineAlerts(alerts = [], staleReason = "") {
  const prefix = staleReason ? `pipeline snapshot stale: ${staleReason}` : "pipeline snapshot stale";
  return [prefix];
}

function pipelineSnapshotFromDisk(maxAgeSec = STATUS_PIPELINE_LATEST_MAX_AGE_SEC, opts = {}) {
  try {
    const payload = parseJson(fs.readFileSync(PIPELINE_LATEST_FILE, "utf8"), null);
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return null;
    const metrics = payload.metrics;
    if (!metrics || typeof metrics !== "object" || Array.isArray(metrics)) return null;
    const generatedUnix = Number(payload.unix || 0);
    const generatedMs = generatedUnix > 0 ? generatedUnix * 1000 : Date.parse(String(payload.generated_at || ""));
    if (!Number.isFinite(generatedMs) || generatedMs <= 0) return null;
    const ageSec = Math.floor((Date.now() - generatedMs) / 1000);
    const ageStale = maxAgeSec > 0 && ageSec > maxAgeSec;
    const dependencyStale = pipelineSnapshotDependencyMtimeMs() > generatedMs + 1000;
    const snapshotHead = String(payload.head || "").trim();
    const currentHead = gitHeadFull();
    const headStale = Boolean(snapshotHead && currentHead && snapshotHead !== currentHead);
    if ((ageStale || dependencyStale || headStale) && !opts.allowStale) return null;
    if (opts.allowStale && STATUS_PIPELINE_STALE_MAX_AGE_SEC > 0 && ageSec > STATUS_PIPELINE_STALE_MAX_AGE_SEC) return null;
    const staleReason = ageStale
      ? `age ${ageSec}s > ${maxAgeSec}s`
      : (headStale ? `git head changed after snapshot: ${snapshotHead.slice(0, 12)} != ${currentHead.slice(0, 12)}` : (dependencyStale ? "control-plane changed after snapshot" : ""));
    const stale = Boolean(ageStale || dependencyStale || headStale);
    return {
      ...metrics,
      alerts: stale ? staleSafePipelineAlerts(metrics.alerts, staleReason) : metrics.alerts,
      status_snapshot_age_sec: ageSec,
      status_snapshot_stale: stale,
      status_snapshot_stale_reason: staleReason,
    };
  } catch {
    return null;
  }
}

function latestPipelineSnapshot(maxAgeSec = STATUS_PIPELINE_LATEST_MAX_AGE_SEC) {
  return pipelineSnapshotFromDisk(maxAgeSec, { allowStale: false });
}

function stalePipelineSnapshot() {
  return pipelineSnapshotFromDisk(STATUS_PIPELINE_LATEST_MAX_AGE_SEC, { allowStale: true });
}

function statusPidAlive(pid) {
  const n = Number(pid || 0);
  if (!Number.isInteger(n) || n <= 0) return false;
  try {
    process.kill(n, 0);
    return true;
  } catch (e) {
    return e?.code === "EPERM";
  }
}

function readPipelineRefreshLock() {
  try {
    const raw = fs.readFileSync(PIPELINE_REFRESH_LOCK_FILE, "utf8");
    const parsed = parseJson(raw, null);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return {
      pid: Number(parsed.pid || 0),
      started_unix: Number(parsed.started_unix || 0),
    };
  } catch {
    return null;
  }
}

function refreshStalePipelineSnapshotAsync(stale = null) {
  if (!STATUS_PIPELINE_ASYNC_REFRESH || STATUS_PIPELINE_INLINE_REFRESH || !stale?.status_snapshot_stale) return null;
  const staleAge = Number(stale.status_snapshot_age_sec || 0);
  if (Number.isFinite(staleAge) && staleAge < STATUS_PIPELINE_LATEST_MAX_AGE_SEC) return null;
  const lock = readPipelineRefreshLock();
  if (lock?.pid && statusPidAlive(lock.pid)) {
    return { status: "in-flight", alert: `pipeline snapshot refresh in flight: pid ${lock.pid}` };
  }
  if (lock) {
    try { fs.rmSync(PIPELINE_REFRESH_LOCK_FILE, { force: true }); } catch {}
  }
  let fd = null;
  try {
    fs.mkdirSync(path.dirname(PIPELINE_REFRESH_LOCK_FILE), { recursive: true });
    fd = fs.openSync(PIPELINE_REFRESH_LOCK_FILE, "wx");
    fs.writeFileSync(fd, JSON.stringify({
      pid: 0,
      started_unix: now,
      reason: stale.status_snapshot_stale_reason || "stale",
    }) + "\n");
    const child = spawn(path.join(ROOT, "scripts", "bounded-command.sh"), [
      "--deadline", String(STATUS_PIPELINE_REFRESH_MAX_SEC),
      "--",
      process.execPath,
      "runner/status-digest.mjs",
      "--json",
    ], {
      cwd: ROOT,
      detached: true,
      stdio: "ignore",
      env: {
        ...process.env,
        APPLEWORM_STATUS_PIPELINE_INLINE_REFRESH: "1",
        APPLEWORM_STATUS_PIPELINE_ASYNC_REFRESH: "0",
        APPLEWORM_STATUS_DIGEST_SLACK: "0",
      },
    });
    fs.ftruncateSync(fd, 0);
    fs.writeSync(fd, JSON.stringify({
      pid: child.pid || 0,
      started_unix: now,
      deadline_sec: STATUS_PIPELINE_REFRESH_MAX_SEC,
      reason: stale.status_snapshot_stale_reason || "stale",
    }) + "\n", 0, "utf8");
    child.unref();
    return { status: "started", pid: child.pid || 0, alert: `pipeline snapshot refresh queued: pid ${child.pid || "unknown"}` };
  } catch (e) {
    try { fs.rmSync(PIPELINE_REFRESH_LOCK_FILE, { force: true }); } catch {}
    return { status: "failed", alert: `pipeline snapshot refresh queue failed: ${clip(String(e?.message || e), 120)}` };
  } finally {
    if (fd !== null) {
      try { fs.closeSync(fd); } catch {}
    }
  }
}

function gitHeadFull() {
  try { return sh("git", ["rev-parse", "HEAD"], { timeout: 15000 }); } catch { return ""; }
}

function writePipelineLatestSnapshot(metrics) {
  const payload = {
    unix: Math.floor(Date.now() / 1000),
    generated_at: new Date().toISOString(),
    root: ROOT,
    head: gitHeadFull(),
    metrics,
  };
  try {
    writeJsonLockedAtomicSync(PIPELINE_LATEST_FILE, payload);
    return { ok: true, payload };
  } catch (e) {
    return { ok: false, error: String(e?.message || e), payload };
  }
}

function refreshedPipelineSnapshot() {
  const stale = stalePipelineSnapshot();
  try {
    const metrics = collectPipelineMetrics({ root: ROOT, mem: MEM });
    const snapshot = writePipelineLatestSnapshot(metrics);
    if (!snapshot.ok) {
      return {
        ...metrics,
        alerts: [`pipeline snapshot refresh write failed: ${snapshot.error}`, ...(Array.isArray(metrics.alerts) ? metrics.alerts : [])],
        status_snapshot_age_sec: 0,
        status_snapshot_stale: false,
        status_snapshot_write_error: snapshot.error,
      };
    }
    return {
      ...metrics,
      status_snapshot_age_sec: 0,
      status_snapshot_stale: false,
      status_snapshot_stale_reason: "",
      status_snapshot_refresh_source: "status-digest",
    };
  } catch (e) {
    if (!stale) throw e;
    return {
      ...stale,
      alerts: [`pipeline snapshot refresh failed: ${String(e?.message || e)}`, ...(Array.isArray(stale.alerts) ? stale.alerts : [])],
      status_snapshot_refresh_error: String(e?.message || e),
    };
  }
}

function pipelineSnapshotForStatus() {
  const latest = latestPipelineSnapshot();
  if (latest) return latest;
  const stale = stalePipelineSnapshot();
  if (stale && !STATUS_PIPELINE_INLINE_REFRESH) {
    const reason = stale.status_snapshot_stale_reason || "snapshot outside fresh window";
    const refresh = refreshStalePipelineSnapshotAsync(stale);
    return {
      ...stale,
      alerts: [
        refresh?.alert || "",
        `pipeline snapshot refresh skipped inline: ${reason}`,
        ...(Array.isArray(stale.alerts) ? stale.alerts : []),
      ].filter(Boolean),
      status_snapshot_refresh_skipped: "inline-refresh-disabled",
      status_snapshot_refresh_async: refresh?.status || "",
    };
  }
  return refreshedPipelineSnapshot();
}

function collect() {
	const pipeline = pipelineSnapshotForStatus();
	const displayQueueSnapshot = statusDisplayQueueSnapshot(pipeline, 8);
	const packageHandoffSnapshot = packageHandoffSnapshotFromPipeline(pipeline, displayQueueSnapshot.rows);
	const displayRowsAuthoritative = displayQueueSnapshot.ok ? displayQueueSnapshot.rows : [];
	const displaySourceRows = displayRowsAuthoritative.length ? displayRowsAuthoritative : packageHandoffSnapshot.rows;
	const queue = displayQueueFromRows(displaySourceRows, 8);
	const pipelineForStatus = {
		...pipeline,
		yield_queue_display: displayQueueSnapshot.rows,
		yield_queue_display_total: displayQueueSnapshot.total ?? displayQueueSnapshot.rows.length,
		yield_queue_display_omitted: displayQueueSnapshot.omitted ?? 0,
		yield_queue_display_source: displayQueueSnapshot.source,
		yield_queue_display_error: displayQueueSnapshot.error || "",
	};
	const gitSample = gitState();
	const doctor = reconcileDoctorWithGit(resolveDoctorState({ git: gitSample }), gitSample);
	const git = reconcileGitWithDoctor(gitSample, doctor);
	const data = {
		unix: now,
		iso: new Date(now * 1000).toISOString(),
		git,
		doctor,
		hunter: lastDigest(),
		yield_queue: queue,
    queue_status: {
	      display_ok: displayQueueSnapshot.ok,
	      display_count: displayQueueSnapshot.rows.length,
	      display_error: displayQueueSnapshot.error,
	      display_source: displayQueueSnapshot.source,
	      display_total: displayQueueSnapshot.total ?? displayQueueSnapshot.rows.length,
	      display_omitted: displayQueueSnapshot.omitted ?? 0,
	      display_fallback_reason: displayQueueSnapshot.fallback_reason || "",
	      handoff_ok: packageHandoffSnapshot.ok,
	      handoff_count: packageHandoffSnapshot.rows.length,
      handoff_error: packageHandoffSnapshot.error,
      handoff_source: packageHandoffSnapshot.source,
      source: displayRowsAuthoritative.length ? "display" : (packageHandoffSnapshot.rows.length ? "handoff-fallback" : "empty"),
    },
    escalations: escalationQueue(),
    submissions: submissionInbox(packageHandoffSnapshot.rows, {
      handoffComplete: packageHandoffSnapshot.ok,
      handoffError: packageHandoffSnapshot.error,
    }),
    ignored: ignoredInbox(),
    variant: variantStatus(),
    mlx: mlxStatus(),
    pipeline: compactStatusPipeline(pipelineForStatus),
  };
  return data;
}

function pipelineSnapshotFreshnessLabel(pipeline = {}) {
  const ageSec = Number(pipeline.status_snapshot_age_sec);
  if (!Number.isFinite(ageSec) || ageSec < 0) return "live collect";
  const age = ageSec >= 3600 ? `${Math.floor(ageSec / 3600)}h` : `${Math.floor(ageSec / 60)}m`;
  return `${pipeline.status_snapshot_stale ? "stale" : "fresh"} ${age}`;
}

function renderPipelineSlackCompact(m) {
  const s = m.variants.statuses || {};
  const freshness = pipelineSnapshotFreshnessLabel(m);
  const buckets = Object.entries(m.queue_metrics.by_kind || {}).map(([k, v]) => `${k}:${v}`).join(",") || "none";
  const esc = m.escalations[0] ? `${clip(m.escalations[0].lead, 52)} attempts=${m.escalations[0].since_progress}${m.escalations[0].hardware_gated ? " hardware-gated" : ""}` : "none";
  const escalationCount = Number.isFinite(Number(m.escalations_full_count)) ? Number(m.escalations_full_count) : m.escalations.length;
  const patchBypass = m.patch_bypass || patchBypassHealth(m);
  const patchBypassLabel = `patch-bypass=${patchBypass.active ? "on" : "off"}/${patchBypass.queue_count || 0}q/${patchBypass.missing_builds || 0}miss/${patchBypass.miss_review_required || 0}mr`;
  const displayQueue = Array.isArray(m.yield_queue_display) ? m.yield_queue_display : (Array.isArray(m.yield_queue) ? m.yield_queue : []);
  const topQueue = displayQueue[0] ? `${displayQueue[0].kind} p${displayQueue[0].priority} ${clip(displayQueue[0].target, 72)}` : "none";
  const needsDiff = m.variants.needs_diff_leads.slice(0, 3).map((r) => `${r.cve || r.lead} ${r.product} ${r.component} p${r.priority}`).join("; ") || "none";
  const expected = m.queue_metrics.expected_artifacts[0]
    ? `${clip(m.queue_metrics.expected_artifacts[0].target, 58)} => ${clip(m.queue_metrics.expected_artifacts[0].required_artifact, 72)}`
    : "";
  const alerts = m.alerts.length ? `Alerts: ${m.alerts.slice(0, 5).map((a) => clip(a, 80)).join("; ")}` : "Alerts: none";
  return [
    `Pipeline (${freshness}): variants rows=${m.variants.rows} unmapped=${s["unmapped"] || 0} needs-diff=${s["needs-diff"] || 0} diffed=${s["diffed"] || 0} covered=${s["covered"] || 0} miss-review=${m.variants.miss_review_required || 0}/${m.variants.miss_review_in_progress || 0} ${patchBypassLabel} refresh=${m.variants.running.length ? "running" : m.variants.last_refresh_age}; queue=${pipelineQueueRowCount(m)} (${buckets}); conversion=${m.conversion.positive}/${m.conversion.window} positive, artifacts=${m.conversion.artifacts}; escalations=${escalationCount}; escalation=${esc}`,
    `Top queue: ${topQueue}`,
    `Needs-diff: ${needsDiff}`,
    expected ? `Next artifact: ${expected}` : "",
    alerts,
  ].filter(Boolean).join("\n");
}

function activeWorkLine(h = {}) {
  const items = Array.isArray(h.active_work_items) ? h.active_work_items : [];
  if (!items.length) return "";
  const first = items[0] || {};
  const target = first.lead || first.line || "";
  const label = first.execute_kind ? `${first.execute_kind} ${target}` : `${first.kind || "work"} ${target}`.trim();
  const extra = items.length > 1 ? ` +${items.length - 1}` : "";
  return `Active work: ${clip(label, 140)}${extra}`;
}

function renderSlack(d, opts = {}) {
  const health = d.doctor.healthy ? "healthy" : (d.doctor.active ? "busy" : "degraded");
  const h = d.hunter;
  const activeWork = activeWorkLine(h);
	const mlx = d.mlx;
	const topQ = d.yield_queue.slice(0, 4).map((r, i) => `${i + 1}. ${r.kind} p${r.priority} ${clip(r.target, 80)}`).join("\n") || "none";
	const esc = d.escalations.slice(0, 3).map((r, i) => `${i + 1}. ${clip(r.lead, 70)} stage=${r.stage} attempts=${r.since_progress}`).join("\n") || "none";
	const sub = d.submissions.blockers.slice(0, 8).map((r, i) => {
		const status = r.status ? ` status=${r.status}` : "";
		const blockers = Array.isArray(r.blockers) && r.blockers.length ? ` blockers=${clip(r.blockers.slice(0, 3).join("; "), 180)}` : "";
		return `${i + 1}. ${r.kind} ${clip(r.target, 76)}${status}${blockers}`;
	}).join("\n") || "none";
  const hiddenReadyCount = Number(d.submissions.package_ready_hidden_count || 0);
  const hiddenReady = hiddenReadyCount > 0 ? ` · package-ready hidden ${hiddenReadyCount} (handoff unavailable)` : "";
  const pkgReady = (d.submissions.package_ready || []).slice(0, 3).map((r, i) => `${i + 1}. ${clip(r.target, 90)}${r.next ? ` -> ${clip(r.next, 120)}` : ""}`).join("\n") || (hiddenReadyCount > 0 ? "hidden until package handoff queue is available" : "none");
  const packageStatus = d.submissions.status_summary || "none";
  const variant = (() => {
    const run = d.variant.running.length ? `running: ${clip(d.variant.running[0], 120)}` : (d.variant.last_log || "idle/no log");
    const v = d.pipeline.variants || {};
    const cov = (p) => {
      const c = v[`${p}_coverage`] || {};
      return `${p} ${c.usable_inputs || 0}/${c.target_count || 0}in ${c.ready_pairs || 0}/${c.expected_pairs || 0}pr ${c.cached_pairs || 0}/${c.expected_pairs || 0}ca ${c.kernel_ready_pairs || 0}/${c.expected_pairs || 0}kr`;
    };
    return `${run} | ${cov("macos")} | ${cov("ios")} | ${cov("ipados")}`;
  })();
  const mlxLine = `server=${mlx.server}; ${clip((mlx.detail || "model=unknown").replaceAll("mlx-community/", ""), 90)}; freeGB=${mlx.memory.freeGB}; swapMB=${Math.round(mlx.memory.swapMB)}; notes=${mlx.useful_notes_1h}/${mlx.attempts_1h}/1h; errors=${mlx.errors_1h}; skipped=${mlx.skipped_empty_1h}`;
  const issueLines = Array.isArray(d.doctor.warn) ? d.doctor.warn : [];
  const issueLimit = 12;
  const issueTail = issueLines.length > issueLimit ? `\n- +${issueLines.length - issueLimit} more overseer-visible issue(s) in data/self_audit_findings.json` : "";
  const warn = issueLines.length ? `\nIssues (${issueLines.length} overseer-visible):\n${issueLines.slice(0, issueLimit).map((w) => `- ${clip(w, 180)}`).join("\n")}${issueTail}` : "";
  if (opts.verbose) {
    return [
`:control_knobs: APPLEWORM control plane · ${health} · head ${d.git.head} (+${d.git.ahead})${d.git.dirty_count ? ` · dirty ${d.git.dirty_count}` : ""}`,
`Hunter: ${h.cycles_window} cycles/${h.window_min || "?"}m window · run ${h.run_total || "?"} total · active ${h.active || 0} · ${h.providers || "providers unknown"}`,
activeWork,
`MLX: ${mlxLine}`,
      `Submissions: ${d.submissions.total} dirs · quarantine ${d.submissions.quarantine} · package statuses ${packageStatus} · package-ready ${d.submissions.package_ready.length}${hiddenReady} · package blockers ${d.submissions.blockers.length}`,
      `Variant: ${clip(variant, 180)}`,
      `Pipeline:\n${renderPipelineSlack(d.pipeline)}`,
      `Top queue:\n${topQ}`,
      `Package ready:\n${pkgReady}`,
      `Open escalation:\n${esc}`,
      `Submission blockers:\n${sub}`,
      warn,
    ].filter(Boolean).join("\n");
  }
  return [
`:control_knobs: APPLEWORM control plane · ${health} · head ${d.git.head} (+${d.git.ahead})${d.git.dirty_count ? ` · dirty ${d.git.dirty_count}` : ""}`,
`Hunter: ${h.cycles_window} cycles/${h.window_min || "?"}m window · run ${h.run_total || "?"} total · active ${h.active || 0} · ${h.providers || "providers unknown"}`,
activeWork,
`MLX: ${mlxLine}`,
    `Submissions: ${d.submissions.total} dirs · quarantine ${d.submissions.quarantine} · package statuses ${packageStatus} · package-ready ${d.submissions.package_ready.length}${hiddenReady} · package blockers ${d.submissions.blockers.length}`,
    `Variant: ${clip(variant, 180)}`,
    renderPipelineSlackCompact(d.pipeline),
    warn,
  ].filter(Boolean).join("\n");
}

function escHtml(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function renderVariantHtml(variants, variant) {
  const cov = (platform) => {
    const c = variants[`${platform}_coverage`] || {};
    const pairs = (c.pairs || []).map((p) =>
      `${p.new_version}→${p.old_version} ready=${p.ready} cached=${p.cached} kernel=${p.kernel_ready}`
    ).join("; ");
    return `<p><b>${platform}</b>: targets=${c.target_count || 0} inputs=${c.usable_inputs || 0}/${c.target_count || 0} ready_pairs=${c.ready_pairs || 0}/${c.expected_pairs || 0} cached_pairs=${c.cached_pairs || 0}/${c.expected_pairs || 0} kernel_pairs=${c.kernel_ready_pairs || 0}/${c.expected_pairs || 0}${pairs ? ` <span class=muted>${escHtml(pairs)}</span>` : ""}</p>`;
  };
  const files = variant.files || {};
  return `<p>${escHtml(variant.running[0] || "not running")}</p><p class=muted>${escHtml(variant.last_log || "no variant-refresh log")}</p>${cov("macos")}${cov("ios")}${cov("ipados")}<p class=muted>tracked files: total=${files.total || 0} macos=${files.macos || 0} ios=${files.ios || 0} ipados=${files.ipados || 0}</p>`;
}

function renderHtml(d) {
  const card = (title, body) => `<section><h2>${escHtml(title)}</h2>${body}</section>`;
  const list = (rows, fn) => rows.length ? `<ol>${rows.map((r) => `<li>${fn(r)}</li>`).join("")}</ol>` : "<p>none</p>";
  return `<!doctype html>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>APPLEWORM Control Plane</title>
<style>
body{font:14px/1.45 -apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;margin:0;background:#101214;color:#e8eaed}
header{padding:16px 20px;border-bottom:1px solid #2a2f35;background:#171a1f;position:sticky;top:0}
main{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:12px;padding:12px}
section{background:#171a1f;border:1px solid #2a2f35;border-radius:8px;padding:12px;min-width:0}
h1{font-size:18px;margin:0 0 4px}h2{font-size:14px;margin:0 0 8px;color:#9ecbff}
p,ol{margin:0}li{margin:0 0 6px;overflow-wrap:anywhere}.muted{color:#9aa4af}.bad{color:#ffb4a9}.ok{color:#b7f7c1}
code{background:#222831;border-radius:4px;padding:1px 4px}
</style>
<header><h1>APPLEWORM Control Plane</h1><div class="muted">${escHtml(d.iso)} · head ${escHtml(d.git.head)} · +${d.git.ahead} · ${d.doctor.healthy ? "<span class=ok>healthy</span>" : (d.doctor.active ? "<span>busy</span>" : "<span class=bad>degraded</span>")}</div></header>
<main>
${card("Runtime", `<p>Hunter: ${d.hunter.cycles_window} cycles/${d.hunter.window_min || "?"}m window, run ${d.hunter.run_total || "?"}, active ${d.hunter.active || 0}</p><p>${escHtml(d.hunter.providers || "providers unknown")}</p><p>Dirty files: ${d.git.dirty_count}</p>`)}
${card("MLX", `<p>Server: <code>${escHtml(d.mlx.server)}</code> ${escHtml(d.mlx.detail || "")}</p><p>Memory: free ${d.mlx.memory.freeGB}GB; swap ${Math.round(d.mlx.memory.swapMB)}MB</p><p>Attempts 1h: ${d.mlx.attempts_1h}; useful notes 1h: ${d.mlx.useful_notes_1h}; errors 1h: ${d.mlx.errors_1h}; skipped empty 1h: ${d.mlx.skipped_empty_1h}</p>${list(d.mlx.notes, (r) => `${escHtml(r.class)} ${escHtml(r.status)} ${escHtml(r.profile || "")} turns=${r.turns}: ${escHtml(r.summary)}`)}`)}
${card("Top Queue", list(d.yield_queue.slice(0, 8), (r) => `<b>${escHtml(r.kind)}</b> p${r.priority} ${escHtml(r.target)}<br><span class=muted>${escHtml(r.next || r.raw)}</span>`))}
${card("Escalation Backlog", list(d.escalations.slice(0, 8), (r) => `<b>${escHtml(r.lead)}</b> stage=${escHtml(r.stage)} attempts_since_progress=${r.since_progress}<br><span class=muted>${escHtml(r.next)}</span>`))}
${card("Submission Inbox", `<p>${d.submissions.total} dirs, ${d.submissions.quarantine} quarantined, ${d.submissions.blockers.length} package blockers</p>${list(d.submissions.recent, (r) => `${escHtml(r.name)} <span class=muted>${new Date(r.mtime * 1000).toISOString()}</span>`)}`)}
${card("Pipeline", renderPipelineHtml(d.pipeline, escHtml))}
${card("Variant", renderVariantHtml(d.pipeline.variants || {}, d.variant))}
${card("Ignored Inbox", list(d.ignored, (r) => `${escHtml(r.surface)} / ${escHtml(r.strategy)}<br><span class=muted>${escHtml(r.reason)}</span>`))}
${card("Doctor Issues", d.doctor.warn.length ? list(d.doctor.warn, (w) => escHtml(w)) : "<p class=ok>none</p>")}
</main>`;
}

// Operator-requested 2026-07-10: NO periodic status pings. Post the full overseer status
// digest to Slack only when the overseer-visible health snapshot is unhealthy. Self-audit
// WARN/CRIT/FAIL rows count here because self-audit is a sensor and Slack is overseer-owned.
// Persistent package-ready rows are handled by notifyPackageReady's 24h reminder throttle;
// package blockers stay visible in forced/status snapshots without becoming hourly Slack noise.
function statusDigestActionable(d) {
	if (pipelineAlertNotificationFingerprint(d)) return true;
	if (d.doctor.active) return false;
	return !d.doctor.healthy;
}

function pipelineAlertFingerprints(data = {}) {
	const alerts = Array.isArray(data?.pipeline?.alerts) ? data.pipeline.alerts : [];
	return [...new Set(alerts
		.map(statusAlertFingerprint)
		.map((line) => String(line || "").trim())
		.filter(Boolean)
		.sort())];
}

function pipelineAlertNotificationFingerprint(data = {}) {
	return pipelineAlertFingerprints(data).join("\n");
}

function selfAuditStatusAlertFingerprint(line = "") {
	const text = String(line || "").trim();
	const doctor = text.match(/^\[(WARN|FAIL|CRIT)\]\s+([\w./-]+)\s+—/i);
	const pipeline = text.match(/^self-audit\s+(WARN|FAIL|CRIT)\s+\[([^\]]+)\]:/i);
	const audit = doctor || pipeline;
	return audit ? `self-audit:${audit[2].trim()}:${audit[1].toLowerCase()}` : "";
}

function statusAlertFingerprint(line = "") {
	const text = String(line || "").trim();
	const audit = selfAuditStatusAlertFingerprint(text);
	if (audit) return audit;
	return pipelineAlertFeedbackFingerprint(text) || text;
}

function statusAlertNotificationChanged(current = "", previous = "") {
	// Migrate legacy rendered doctor lines, but preserve already-canonical
	// identities: the generic feedback normalizer is not idempotent.
	const prior = new Set(String(previous || "").split("\n").filter(Boolean)
		.map((fp) => selfAuditStatusAlertFingerprint(fp) || fp));
	const severity = { warn: 1, fail: 2, crit: 2 };
	return String(current || "").split("\n").filter(Boolean).some((fp) => {
		if (prior.has(fp)) return false;
		const audit = fp.match(/^(self-audit:.+):(warn|fail|crit)$/);
		if (!audit) return true;
		// Legacy pipeline markers used key-only identities. Treat them as WARN.
		if (prior.has(audit[1]) && severity[audit[2]] <= severity.warn) return false;
		return !Object.entries(severity).some(([level, rank]) => rank >= severity[audit[2]] && prior.has(`${audit[1]}:${level}`));
	});
}

function doctorActiveAlertFingerprint(data = {}) {
	const doctor = data?.doctor || {};
	if (doctor.healthy) return "";
	if (doctor.active) return "";
	const warnings = Array.isArray(doctor.warn) ? doctor.warn.filter(Boolean).sort() : [];
	if (warnings.length) {
		// Stabilize self-audit warnings to key + severity so changing row counts
		// (e.g., miss-review debt, variant-demand missing builds) do not re-alert Slack.
		const stableWarnings = [...new Set(warnings.map(statusAlertFingerprint))].sort();
		return stableWarnings.join("\n");
	}
	const failures = Array.isArray(doctor.key)
		? doctor.key.filter((line) => /\[(?:FAIL|CRIT)\]/i.test(String(line || ""))).sort()
		: [];
	return failures.length ? failures.join("\n") : "doctor-unhealthy";
}

function readDoctorActiveNotificationState() {
	try {
		const state = JSON.parse(fs.readFileSync(DOCTOR_ACTIVE_NOTIFIED_FILE, "utf8"));
		if (state && state.version === 1 && typeof state.fingerprint === "string") return state;
	} catch {}
	return null;
}

function clearDoctorActiveNotificationState() {
	try { fs.rmSync(DOCTOR_ACTIVE_NOTIFIED_FILE, { force: true }); } catch {}
}

function readPipelineAlertNotificationState() {
	try {
		const state = JSON.parse(fs.readFileSync(PIPELINE_ALERT_NOTIFIED_FILE, "utf8"));
		if (state && state.version === 1 && typeof state.fingerprint === "string") return state;
	} catch {}
	return null;
}

function clearPipelineAlertNotificationState() {
	try { fs.rmSync(PIPELINE_ALERT_NOTIFIED_FILE, { force: true }); } catch {}
}

async function postDoctorDigest(text, data, args = new Set()) {
	const doctorFingerprint = doctorActiveAlertFingerprint(data);
	const pipelineFingerprint = pipelineAlertNotificationFingerprint(data);
	if (!doctorFingerprint && !data?.doctor?.active) {
		clearDoctorActiveNotificationState();
	}
	if (!pipelineFingerprint) clearPipelineAlertNotificationState();
	if (!doctorFingerprint && !pipelineFingerprint) return postSlack(text, data, args);
	const force = args.has("--force-slack") || process.env.APPLEWORM_STATUS_DIGEST_FORCE_SLACK === "1";
	const priorDoctor = readDoctorActiveNotificationState();
	const priorPipeline = readPipelineAlertNotificationState();
	const doctorChanged = Boolean(doctorFingerprint && priorDoctor?.fingerprint !== doctorFingerprint
		&& statusAlertNotificationChanged(doctorFingerprint, priorDoctor?.fingerprint));
	const pipelineChanged = Boolean(pipelineFingerprint && priorPipeline?.fingerprint !== pipelineFingerprint
		&& statusAlertNotificationChanged(pipelineFingerprint, priorPipeline?.fingerprint));
	if (!force && !doctorChanged && !pipelineChanged) return "slack-skipped-duplicate-health";
	const result = await postSlack(text, data, args);
	if (result === "slack-ok" && !force) {
		if (doctorFingerprint) {
			try {
				writeJsonLockedAtomicSync(DOCTOR_ACTIVE_NOTIFIED_FILE, {
					version: 1,
					fingerprint: doctorFingerprint,
					last_notified_unix: now,
				});
			} catch {}
		}
		if (pipelineFingerprint) {
			try {
				writeJsonLockedAtomicSync(PIPELINE_ALERT_NOTIFIED_FILE, {
					version: 1,
					fingerprint: pipelineFingerprint,
					alert_count: pipelineAlertFingerprints(data).length,
					last_notified_unix: now,
				});
			} catch {}
		}
	}
	return result;
}

async function postSlack(text, data, args = new Set()) {
  const force = args.has("--force-slack") || process.env.APPLEWORM_STATUS_DIGEST_FORCE_SLACK === "1";
  if (!force && (process.env.APPLEWORM_STATUS_DIGEST_SLACK || "0") !== "1") return "slack-disabled";
  if (!force && !statusDigestActionable(data)) return "slack-skipped-non-actionable";
  // One reader for the runtime webhook (scripts/slack-webhook-lib.sh): it prints only an https URL, so an empty
  // value can no longer leak the raw `slack_webhook: ""` config line through as the URL.
  const url = process.env.APPLEWORM_SLACK_WEBHOOK || sh("bash", ["-c", ". scripts/slack-webhook-lib.sh && appleworm_slack_webhook_from config/runtime.yaml"]);
  if (!url) return "no-webhook";
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ text }),
    signal: AbortSignal.timeout(10000),
  });
  return res.ok ? "slack-ok" : `slack-http-${res.status}`;
}

const HW_NOTIFIED_FILE = path.join(ROOT, "data", "learning", "hw_blocked_notified.json");
const HW_STUCK_THRESHOLD = 20; // attempts_since_progress before a hardware-gated lead is "clearly blocked"
const PACKAGE_READY_NOTIFIED_FILE = path.join(ROOT, "data", "learning", "package_ready_notified.json");
const HUMAN_ACTION_NOTIFIED_FILE = path.join(ROOT, "data", "learning", "human_action_notified.json");
const PACKAGE_READY_REMINDER_SEC = (() => {
  const n = Number(process.env.APPLEWORM_PACKAGE_READY_REMINDER_SEC);
  return Number.isFinite(n) && n > 0 ? Math.floor(n) : 24 * 3600;
})();

// hardwareNeeded names the absent device from the lead's mutation/surface text.
function hardwareNeeded(r) {
  return r.hardware_label || hardwareGateLabel(r) || "specific hardware";
}

function hardwareSynthesis(r) {
  return r.hardware_synthesis || hardwareSynthesisPlan(r) || "";
}

// notifyHardwareBlocked posts ONE clear Slack card per hardware-blocked lead (deduped via a
// marker file), so a lead parked on absent hardware is VISIBLE instead of silently cheap-skipping
// every cycle. Re-notifies only for a newly-blocked lead, never on each digest run.
async function notifyHardwareBlocked(data) {
  const stuck = (data.pipeline?.escalations || []).filter((r) => r.hardware_gated && (r.since_progress || 0) >= HW_STUCK_THRESHOLD);
  let notified = {};
  try { notified = JSON.parse(fs.readFileSync(HW_NOTIFIED_FILE, "utf8")); } catch {}
  let changed = false;
  for (const r of stuck) {
    if (notified[r.lead]) continue;
    const synth = hardwareSynthesis(r);
    const next = synth ? `\nSynthesis audit: ${synth}` : "";
    const text = `:red_circle: *BLOCKED on hardware/state* — \`${r.lead}\`\nNeeds ${hardwareNeeded(r)}; current host state does not satisfy the target path, so it cheap-skips every cycle. Parked after ${r.since_progress} attempts (re-checked periodically; auto-resumes if device/state appears).${next}\nAttach or activate the required device state, run the synthesis audit, or close the escalation to drop it.`;
    console.error(`[hw-blocked] ${r.lead}: ${await postSlack(text, data, new Set(["--force-slack"]))}`);
    notified[r.lead] = Math.floor(Date.now() / 1000);
    changed = true;
  }
  if (changed) {
    try { writeJsonLockedAtomicSync(HW_NOTIFIED_FILE, notified); } catch {}
  }
}

function packageReadyName(row = {}) {
  if (row.name) return String(row.name).trim();
  const raw = String(row.target || row.package_dir || "").trim();
  if (raw) return path.basename(raw.replace(/\/+$/, ""));
  const m = String(row.raw || "").match(/\bpackage=([^ ]+)/);
  if (m) return path.basename(m[1].replace(/\/+$/, ""));
  return "";
}

async function notifyPackageReady(data, args = new Set()) {
  const ready = data?.submissions?.package_ready || [];
  let notified = {};
  try { notified = JSON.parse(fs.readFileSync(PACKAGE_READY_NOTIFIED_FILE, "utf8")); } catch {}
  const active = new Set();
  let changed = false;
  for (const row of ready) {
    const name = packageReadyName(row);
    if (!name) continue;
    active.add(name);
    const rec = notified[name] || {};
    const last = Number(rec.last_notified_unix || 0);
    const first = last <= 0;
    const due = first || now - last >= PACKAGE_READY_REMINDER_SEC;
    if (!due) continue;
    const target = String(row.target || row.package_dir || path.join("submissions", name));
    const defaultNext = `./bin/appleworm-mem package-status -dir ${target} -status sent -note OE...`;
    const next = row.next_command || (row.kind === QUEUE_KIND.PACKAGE_READY ? defaultNext : row.next || defaultNext);
    const readyStatus = OPERATOR_READY_PACKAGE_STATUSES.has(String(row.status || "")) ? row.status : "submit-ready";
    const reminder = first ? "" : `\nReminder: still ${readyStatus} after ${Math.round(PACKAGE_READY_REMINDER_SEC / 3600)}h.`;
    const text = `:rotating_light: *PACKAGE READY* — \`${name}\`\nStatus: \`${readyStatus}\`${row.base_package ? ` (addendum to sent \`${row.base_package}\`)` : ""}, \`package-lint\` OK, and full package queue clear. Upload to Apple, then mark it sent:\n\`${next}\`${reminder}`;
    const result = await postSlack(text, data, new Set([...args, "--force-slack"]));
    console.error(`[package-ready] ${name}: ${result}`);
    if (result === "slack-ok") {
      notified[name] = {
        status: readyStatus,
        first_notified_unix: Number(rec.first_notified_unix || now),
        last_notified_unix: now,
        reminders: Number(rec.reminders || 0) + (first ? 0 : 1),
        next,
      };
      changed = true;
    }
  }
  for (const name of Object.keys(notified)) {
    if (active.has(name)) continue;
    delete notified[name];
    changed = true;
  }
  if (changed) {
    try { writeJsonLockedAtomicSync(PACKAGE_READY_NOTIFIED_FILE, notified); } catch {}
  }
}

// notifyHumanActionRequired posts a :warning: card for every package parked in a state that
// still needs the operator (triage-ready / gated-review): package-lint may be clean and the
// automated red-team artifacts present, but a HUMAN must red-team + upload it. Without this a
// ready-but-held finding (e.g. a tcc/sandbox class the loop can't self-clear) sits silent.
// Deduped + 24h reminders via its own marker file, mirroring notifyPackageReady.
async function notifyHumanActionRequired(data, args = new Set()) {
  const pending = data?.submissions?.human_action || [];
  let notified = {};
  try { notified = JSON.parse(fs.readFileSync(HUMAN_ACTION_NOTIFIED_FILE, "utf8")); } catch {}
  const active = new Set();
  let changed = false;
  for (const row of pending) {
    const name = packageReadyName(row);
    if (!name) continue;
    active.add(name);
    const rec = notified[name] || {};
    const last = Number(rec.last_notified_unix || 0);
    const first = last <= 0;
    const due = first || now - last >= PACKAGE_READY_REMINDER_SEC;
    if (!due) continue;
    const target = String(row.target || path.join("submissions", name));
    const lint = row.lint_ok === false ? " (package-lint NOT clean — fix or override)" : "";
    const reminder = first ? "" : `\nReminder: still \`${row.status}\` after ${Math.round(PACKAGE_READY_REMINDER_SEC / 3600)}h — no operator action yet.`;
    const note = row.note ? `\n${row.note}` : "";
    const text = `:warning: *HUMAN ACTION REQUIRED* — \`${name}\`\nStatus: \`${row.status}\`${lint}. The loop finished packaging; a human must red-team (real boundary vs by-design/dup) and upload it — it will NOT auto-submit.${note}\nReview: \`${target}\` · then set \`submit-ready\`, \`hold\`, or \`suppressed\` with a reason.${reminder}`;
    const result = await postSlack(text, data, new Set([...args, "--force-slack"]));
    console.error(`[human-action] ${name} (${row.status}): ${result}`);
    if (result === "slack-ok") {
      notified[name] = {
        status: row.status,
        first_notified_unix: Number(rec.first_notified_unix || now),
        last_notified_unix: now,
        reminders: Number(rec.reminders || 0) + (first ? 0 : 1),
      };
      changed = true;
    }
  }
  for (const name of Object.keys(notified)) {
    if (active.has(name)) continue;
    delete notified[name];
    changed = true;
  }
  if (changed) {
    try { writeJsonLockedAtomicSync(HUMAN_ACTION_NOTIFIED_FILE, notified); } catch {}
  }
}

async function main() {
  const args = new Set(process.argv.slice(2));
  const data = collect();
  writeJsonLockedAtomicSync(path.join(STATUS_DIR, "status.json"), data);
  writeFileLockedAtomicSync(path.join(STATUS_DIR, "index.html"), renderHtml(data));
  const verbose = args.has("--verbose") || process.env.APPLEWORM_STATUS_VERBOSE === "1";
  const text = renderSlack(data, { verbose });
  if (args.has("--json")) {
    console.log(JSON.stringify(data, null, 2));
  } else {
    console.log(text);
  }
  if (args.has("--slack")) {
      console.error(await postDoctorDigest(text, data, args));
      await notifyPackageReady(data, args); // status-driven package-ready card, 24h reminders until sent
      await notifyHumanActionRequired(data, args); // :warning: card while a triage-ready pkg needs human red-team/upload
      await notifyHardwareBlocked(data); // one clear card per hardware-blocked lead (deduped)
  }
}

main().catch((e) => {
  console.error(e?.stack || e?.message || e);
  process.exit(1);
});

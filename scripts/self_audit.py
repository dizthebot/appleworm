#!/usr/bin/env python3
"""
APPLEWORM self-audit / health + methodology monitor.

The improver/overseer optimizes a scalar reward (findings-per-cycle) by local tweaks inside a fixed
frame. It is structurally blind to: liveness (is each component alive + PRODUCING), resource rot
(unbounded logs, full disk), exploration stagnation (loop re-treading covered code), methodology
gaps (unanchored fuzzers running without a mapped leaf), and reward-flatline (4 days / 0 findings should
QUESTION THE FRAME, not tune harder). This auditor adds those as FIRST-CLASS signals, separate from
reward. It: (1) runs liveness/resource/exploration/methodology checks each tick, (2) detects deltas
vs the last tick via a state file, (3) Slacks genuine CRIT / newly-tripped WARN (gated on transition,
no spam), (4) writes a short summary the hunt prompt injects so the LOOP itself sees + adapts, and
(5) takes autonomous frame-question actions: on exploration stagnation it rotates data/focus.json through high-payout interventions.

Runs from com.appleworm.selfaudit (LaunchDaemon) every AUDIT_INTERVAL. Stdlib only.
"""
import argparse, calendar, csv, datetime, fcntl, hashlib, io, json, os, re, shlex, signal, sqlite3, stat, subprocess, sys, tempfile, time, urllib.request
from pathlib import Path


def script_dir():
    return os.path.dirname(os.path.abspath(__file__))


ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
LEARN = os.path.join(ROOT, "data", "learning")
LOCAL_DISABLED = os.path.join(ROOT, "data", "APPLEWORM_LOCAL_DISABLED")
STATE = os.path.join(ROOT, "data", "self_audit_state.json")
STATE_LOCK = os.path.join(ROOT, "data", "self_audit_state.lock")
HUNT_LOG = os.path.join(ROOT, "data", "hunt_events.jsonl")
APPLEWORM_MEM = os.environ.get("APPLEWORM_MEM_BIN") or os.path.join(ROOT, "bin", "appleworm-mem")
CODEX_CHILD_STATE = os.path.join(ROOT, "data", "codex_children.json")
MAINTENANCE_RESTART_MARKER = os.path.join(ROOT, "data", "APPLEWORM_MAINTENANCE_RESTART")
SUMMARY = os.path.join(ROOT, "data", "self_audit_summary.json")   # injected into buildPrompt
FOCUS = os.path.join(ROOT, "data", "focus.json")
ACTIVE_METHODS = os.path.join(ROOT, "data", "active_methods.json")
LOG = os.path.join(ROOT, "logs", "self-audit.log")
# Runtime config (renamed from config/m2.yaml in the open-source prep); read only for the Slack webhook.
CFG = os.path.join(ROOT, "config", "runtime.yaml")
OVERSEER_REPORT_LOGS = [
    os.path.join(ROOT, "logs", "overseer.out"),
    os.path.join(ROOT, "logs", "overseer.err"),
    os.path.join(ROOT, "hunt.log"),
]
HUNTER_ENTRYPOINTS = ("hunt-orchestrator.mjs", "hunt-claude.mjs")
HUNTER_ENTRYPOINT_RE = r"hunt-(?:orchestrator|claude)\.mjs"


def hunter_command(cmd):
    return any(("runner/" + name) in str(cmd) for name in HUNTER_ENTRYPOINTS)


def env_float(name, default):
    try:
        v = float(os.environ.get(name, default))
        return v if v > 0 else default
    except Exception:
        return default


SLACK_TIMEOUT_SEC = env_float("APPLEWORM_SELF_AUDIT_SLACK_TIMEOUT", 5)
MIN_SELF_AUDIT_ALERT_REMINDER_SEC = 24 * 3600
SELF_AUDIT_ALERT_REMINDER_SEC = max(
    MIN_SELF_AUDIT_ALERT_REMINDER_SEC,
    int(env_float("APPLEWORM_SELF_AUDIT_ALERT_REMINDER_SEC", MIN_SELF_AUDIT_ALERT_REMINDER_SEC)),
)
SLACK_ENABLED = os.environ.get("APPLEWORM_SELF_AUDIT_SLACK", "0").strip().lower() in ("1", "true", "yes", "on")
PUSH_WARN_GRACE_SEC = int(env_float("APPLEWORM_PUSH_WARN_GRACE_SEC", 300))
MAINTENANCE_RESTART_GRACE_SEC = int(env_float("APPLEWORM_MAINTENANCE_RESTART_GRACE_SEC", 300))
SELF_AUDIT_PROCESS_SCAN_TIMEOUT = env_float("APPLEWORM_SELF_AUDIT_PROCESS_SCAN_TIMEOUT", 5)
SELF_AUDIT_LOCK_TIMEOUT_SEC = env_float("APPLEWORM_SELF_AUDIT_LOCK_TIMEOUT_SEC", 10)
SELF_AUDIT_PS_PROBES = os.environ.get("APPLEWORM_SELF_AUDIT_PS_PROBES", "0").strip().lower() in ("1", "true", "yes", "on")
# A restart-capable control-plane process (hunter, overseer, host-reaper) is relaunched by its
# own supervisor, so ONE completed negative sample only proves "not running at this instant",
# never "dead". Measured on logs/self-audit.log (16959 audit ticks): 362 `hunt-orchestrator.mjs DEAD`
# CRITs, of which 268 were already alive again on the very next tick (median gap 77s, p90 outage
# 31s) and only 11 outages ever lasted >=300s. Those single-sample CRITs latch into
# data/learning/pipeline_latest.json as the top blocking alert and burn an overseer pass on a
# process that has been alive for minutes. Absence must therefore be CONFIRMED across ticks
# before it is reported DEAD — the same "return code != proof" rule PROBE_INCOMPLETE already
# applies to unfinished probes. The supervisor (runner/hunter-supervisor.mjs) relaunches off its
# own probe and never reads this level, so debouncing the finding does not delay any recovery.
LIVENESS_DEAD_CONFIRM_SEC = int(env_float("APPLEWORM_LIVENESS_DEAD_CONFIRM_SEC", 300))

# thresholds
HUNTLOG_CAP_MB = 512
DISK_FLOOR_GB = 12
CYCLE_STALL_TICKS = 2          # cycle # not advancing for this many audits => runner wedged
HUNTLOG_IDLE_WARN_MIN = 35     # runner's own codex stall killer defaults to 45m
HUNTLOG_IDLE_CRIT_MIN = 55     # quiet beyond stall window means audit should page
HUNTER_ACTIVE_WORK_MAX_SEC = 2 * 60 * 60
COVERAGE_FLAT_TICKS = 6        # coverage cells not growing for this many audits => exploration stalled
FRAME_STALE_H = int(os.environ.get("APPLEWORM_FRAME_STALE_H", "48"))  # no new finding for this long => question the frame (finding-age alone; coverage growth must not mask it)
CLASS_STARVE_H = int(os.environ.get("APPLEWORM_CLASS_STARVE_H", "36"))  # a payout class not hunted this long => the focus rotation is not covering it
ACTIVE_METHOD_TTL_SEC = int(env_float("APPLEWORM_ACTIVE_METHOD_TTL_SEC", 1800))
UNMAPPED_METHOD_QUARANTINE_SEC = int(env_float("APPLEWORM_UNMAPPED_METHOD_QUARANTINE_SEC", 6 * 3600))
UNMAPPED_METHOD_AUTOSTOP = os.environ.get("APPLEWORM_UNMAPPED_METHOD_AUTOSTOP", "1").lower() not in ("0", "false", "no", "off")
FRAME_FOCUS_INTERVAL_SEC = int(env_float("APPLEWORM_FRAME_FOCUS_INTERVAL_SEC", 1800))
# SINGLE SOURCE OF TRUTH: the win-class focus rotation lives in config/win_classes.json
# (read by runner/hunt-orchestrator.mjs, runner/mlx-ondemand.mjs, cmd/appleworm-mem class-factors,
# and here). Do NOT re-type these lists -- edit the JSON. test_self_audit.py pins these to the
# JSON so the languages cannot drift (CLAUDE.md single-source-of-truth HARD RULE; see the
# 2026-10-23 scattered-shared-state drift audit, cluster #5).
with open(os.path.join(ROOT, "config", "win_classes.json"), encoding="utf-8") as _wc_f:
    _WIN_CLASS_CONFIG = json.load(_wc_f)
FRAME_ROTATION_WIN_CLASSES = tuple(_WIN_CLASS_CONFIG["focus_classes"])
FRAME_ROTATION_DROPPED = tuple(_WIN_CLASS_CONFIG["rotation_dropped"])
FRAME_FOCUS_SEQUENCE = list(_WIN_CLASS_CONFIG["focus_frames"])
JACKALOPE_LOG = os.environ.get("APPLEWORM_JACKALOPE_LOG", os.path.join(ROOT, "logs", "afl-coretext-font.log"))
JACKALOPE_WATCHDOG = os.path.join(ROOT, "scripts", "jackalope_watchdog.py")
JACKALOPE_STAGE = os.path.join(ROOT, "scripts", "stage-campaign.py")
CAMPAIGN_HYGIENE = os.path.join(ROOT, "scripts", "campaign-hygiene.py")
JACKALOPE_CAMPAIGN_ID = os.environ.get("APPLEWORM_JACKALOPE_CAMPAIGN_ID", "coretext-font-afl")
JACKALOPE_LABEL = os.environ.get("APPLEWORM_JACKALOPE_LABEL", "com.appleworm.jackalope")
RESOURCE_GUARD_STATE = os.environ.get("APPLEWORM_RESOURCE_GUARD_STATE", os.path.join(ROOT, "data", "resource_guard.json"))
CAMPAIGN_METRICS = os.environ.get("APPLEWORM_CAMPAIGN_METRICS", os.path.join(ROOT, "data", "campaign_metrics.jsonl"))
CAMPAIGN_METRICS_MAX_AGE_SEC = int(env_float("APPLEWORM_CAMPAIGN_METRICS_MAX_AGE_SEC", 900))
CAMPAIGN_HYGIENE_COOLDOWN_SEC = int(env_float("APPLEWORM_CAMPAIGN_HYGIENE_COOLDOWN_SEC", 6 * 3600))
JACKALOPE_AUTOFIX = os.environ.get("APPLEWORM_JACKALOPE_AUTOFIX", "1").lower() not in ("0", "false", "no", "off")
JACKALOPE_AUTOFIX_INTERVAL_SEC = int(env_float("APPLEWORM_JACKALOPE_AUTOFIX_INTERVAL_SEC", 1800))
CODEX_CHILD_MAX_SEC = int(env_float(
    "APPLEWORM_CODEX_CHILD_MAX_SEC",
    (env_float("APPLEWORM_CODEX_CYCLE_TIMEOUT_MS", 7200000) / 1000.0) + 900,
))
CODEX_CHILD_AUTOFIX = os.environ.get("APPLEWORM_CODEX_CHILD_AUTOFIX", "1").lower() not in ("0", "false", "no", "off")
NEEDS_DIFF_ENFORCER = os.path.join(ROOT, "scripts", "enforce_needs_diff_timeout.py")
NEEDS_DIFF_ENFORCER_INTERVAL_SEC = int(env_float("APPLEWORM_NEEDS_DIFF_ENFORCER_INTERVAL_SEC", 3600))
INCOMPLETE_FIX_SCAN_ENFORCER = os.path.join(ROOT, "scripts", "enforce_incomplete_fix_scan.py")
# Offline byte-signature incomplete-fix back-version scan over cached kernelcaches. Heavier
# than the needs-diff ledger walk (it disassembles + scans every cached build), so it runs on
# a slow interval; it is non-hunt-path (reads the manifest + work/variant-kernel/ only).
INCOMPLETE_FIX_SCAN_INTERVAL_SEC = int(env_float("APPLEWORM_INCOMPLETE_FIX_SCAN_INTERVAL_SEC", 21600))
NEW_HELPER_REVERT_ENFORCER = os.path.join(ROOT, "scripts", "enforce_new_helper_revert_scan.py")
# Complementary back-version scan: a security helper ADDED in a same-major release (a fix) but
# GONE by the newest cached build of that major -- a dropped/reverted guard the byte-sig
# scanner's kernel-func-diff "module grew" feed is structurally blind to. nm text-symbol set
# algebra over cached kernelcaches, no disasm; non-hunt-path; daily interval.
NEW_HELPER_REVERT_ENFORCER_INTERVAL_SEC = int(env_float("APPLEWORM_NEW_HELPER_REVERT_INTERVAL_SEC", 86400))
RESEARCH_INTEL_FEED_INTERVAL_SEC = int(env_float("APPLEWORM_RESEARCH_INTEL_FEED_INTERVAL_SEC", 21600))
# The apple-cves -> manifest projection is LOCAL (sqlite read + JSON write, ~0.5s against the
# live 4.2k-row store), so it runs far more often than the 6h network feed poll. Until this
# lane existed the only reprojector was `apple-cves sync`'s feed branch, which the overseer
# gates on missing_count/stale_count -- i.e. on whether Apple PUBLISHED something. A store that
# only changes row STATUS (the normal diff/diffed enrichment path) therefore left
# data/intel/apple_research_intel.json frozen while cve.db kept advancing, and because
# `research-intel leads` filters on manifest status the drift silently changed the queue.
RESEARCH_INTEL_APPLE_CVES_PROJECTION_INTERVAL_SEC = int(
    env_float("APPLEWORM_RESEARCH_INTEL_APPLE_CVES_PROJECTION_INTERVAL_SEC", 1800))
PACKAGE_HOLD_ENFORCER = os.path.join(ROOT, "scripts", "enforce_package_hold_timeout.py")
PACKAGE_HOLD_ENFORCER_INTERVAL_SEC = int(env_float("APPLEWORM_PACKAGE_HOLD_ENFORCER_INTERVAL_SEC", 3600))
ESCALATION_ROT_ENFORCER_INTERVAL_SEC = int(env_float("APPLEWORM_ESCALATION_ROT_ENFORCER_INTERVAL_SEC", 3600))
ESCALATION_ROT_DAYS = env_float("APPLEWORM_ESCALATION_ROT_DAYS", 7)
ESCALATION_ROT_MIN = int(env_float("APPLEWORM_ESCALATION_ROT_MIN", 20))
# Actuator gate, separate from the WARN visibility threshold above. Any capability-refutable rotting park is
# re-probed (escalate-reprobe is itself bounded per run and capability-gated). Gating the actuator on
# ESCALATION_ROT_MIN=20 left 17 eligible parks (9 tart-vm) un-re-probed on 2026-12-13 while capability=1.
ESCALATION_REPROBE_MIN = max(1, int(env_float("APPLEWORM_ESCALATION_REPROBE_MIN", 1)))
ESCALATION_REPROBE_MAX = int(env_float("APPLEWORM_ESCALATION_REPROBE_MAX", 10))
# Deliberately well past ESCALATION_ROT_DAYS (7): that window is "worth another bounded
# retest"; this one is "has had many chances to clear on its own and still hasn't -- the
# resource itself may be broken, not just slow". 3x the rot window, not a bare multiple of
# it, so the two thresholds read as distinct concerns rather than one knob typo'd twice.
ESCALATION_CAPABILITY_STALE_DAYS = env_float("APPLEWORM_ESCALATION_CAPABILITY_STALE_DAYS", 21)
ESCALATIONS_LEDGER = os.path.join(ROOT, "data", "learning", "escalations.json")
# The reprobe-eligible resource-park subtype set is DEFINED ONCE, in Go
# (learning.resourceReprobeSubtypes, exported via `appleworm-mem escalate-reprobe
# -print-subtypes -json`) and derived at runtime by resource_reprobe_subtypes(). This
# tuple is ONLY the last-resort fallback when the binary call fails; it is logged
# whenever used and must never be treated as the source of truth.
RESOURCE_REPROBE_SUBTYPES_FALLBACK = {
    "producer-absent": "adhoc_app_sandbox_producer_launch",
    "consumer-absent": "adhoc_app_sandbox_producer_launch",
    "session-absent": "adhoc_app_sandbox_producer_launch",
    "gui-session": "gui_capable_sipon_aqua_session",
    "tart-vm": "tart_sipon_guest_exec",
}
# The one metric that the bare-metal adhoc_app_sandbox_producer_launches() oracle speaks for.
PRODUCER_LAUNCH_METRIC = "adhoc_app_sandbox_producer_launch"
_RESOURCE_REPROBE_SUBTYPES_CACHE = None
SUBMITTED_SURFACE_ENFORCER = os.path.join(ROOT, "scripts", "enforce_submitted_surface_recording.py")
SUBMITTED_SURFACE_ENFORCER_INTERVAL_SEC = int(env_float("APPLEWORM_SUBMITTED_SURFACE_ENFORCER_INTERVAL_SEC", 3600))
UNCERTIFIED_DIFF_ACTUATOR_INTERVAL_SEC = int(env_float("APPLEWORM_UNCERTIFIED_DIFF_ACTUATOR_INTERVAL_SEC", 3600))
MISS_REVIEW_ACTUATOR_INTERVAL_SEC = int(env_float("APPLEWORM_MISS_REVIEW_ACTUATOR_INTERVAL_SEC", 3600))
# Host seed freshness: the Tart SIP bases track the host build, but nothing watched whether the
# HOST itself trails Apple's newest enrolled seed. `softwareupdate --list` is slow + network-bound
# and OS betas drop ~weekly, so the probe is interval-cached and re-emitted from cache each tick.
HOST_SEED_CHECK_INTERVAL_SEC = int(env_float("APPLEWORM_HOST_SEED_CHECK_INTERVAL_SEC", 43200))  # 12h
HOST_SEED_LIST_TIMEOUT_SEC = int(env_float("APPLEWORM_HOST_SEED_LIST_TIMEOUT_SEC", 150))
# Actuator timeouts MUST carry headroom over the measured run. `-fix-miss-review`
# rewrites every parked row: ~114s wall idle, and it timed out at a bare 300s on
# the loaded runtime host, persisting nothing and leaving the obligation PRODUCER
# dark. Keep the value well under one tick (com.appleworm.selfaudit StartInterval=1500s)
# so a slow run cannot overlap the next launchd invocation.
MISS_REVIEW_ACTUATOR_TIMEOUT_SEC = int(env_float("APPLEWORM_MISS_REVIEW_ACTUATOR_TIMEOUT_SEC", 900))
UNCERTIFIED_DIFF_ACTUATOR_TIMEOUT_SEC = int(env_float("APPLEWORM_UNCERTIFIED_DIFF_ACTUATOR_TIMEOUT_SEC", 900))
GIT_PUSH_RELAY = os.path.join(ROOT, "scripts", "appleworm-git-push-relay.sh")
PUSH_AUTORELAY = os.environ.get("APPLEWORM_PUSH_AUTORELAY", "1").strip().lower() not in ("0", "false", "no", "off")


def sh(cmd, timeout=15, status=None):
    """Run cmd and return its stripped stdout.

    ``status`` is an optional dict that receives ``completed``: True when the child
    ran to completion, False when it was killed on timeout or failed to exec.
    Callers that read empty output as a negative observation MUST consult it — an
    unfinished probe means UNKNOWN, never "the target is absent".
    """
    def mark(completed):
        if isinstance(status, dict):
            status["completed"] = completed

    mark(True)
    proc = None
    try:
        proc = subprocess.Popen(
            ["bash", "-c", cmd],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        out, _ = proc.communicate(timeout=timeout)
        return (out or "").strip()
    except subprocess.TimeoutExpired:
        mark(False)
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
            try:
                proc.communicate(timeout=2)
            except Exception:
                pass
        return ""
    except Exception:
        mark(False)
        return ""


def self_audit_ps_probes_enabled():
    return SELF_AUDIT_PS_PROBES


def bounded_command_output(argv, timeout=5, status=None):
    """Run argv and return its raw stdout.

    ``status`` mirrors :func:`sh` — it receives ``completed`` so a caller can tell an
    empty result ("nothing matched") apart from a killed probe ("we do not know").
    """
    def mark(completed):
        if isinstance(status, dict):
            status["completed"] = completed

    mark(True)
    proc = None
    try:
        proc = subprocess.Popen(
            argv,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        out, _ = proc.communicate(timeout=timeout)
        return out or ""
    except subprocess.TimeoutExpired:
        mark(False)
        if proc is not None:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        return ""
    except Exception:
        mark(False)
        return ""


DEFAULT_DOCTOR_TIMEOUT_SECONDS = int(env_float("APPLEWORM_SELF_AUDIT_DOCTOR_TIMEOUT_SEC", 120))


def run_appleworm_doctor(timeout=DEFAULT_DOCTOR_TIMEOUT_SECONDS):
    def output_text(value):
        if value is None:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value)

    # A full doctor normally takes substantial time on the CVE and feedback
    # ledgers. Give lock acquisition and the actual probe separate bounded
    # windows; sharing one 120s deadline killed a healthy second doctor after
    # the first consumed most of it.
    lock_wait = max(1, int(timeout))
    total_timeout = lock_wait + timeout + 5
    try:
        proc = subprocess.run(
            [os.path.join(ROOT, "bin", "appleworm-mem"), "doctor", "-wait-lock", str(lock_wait)],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=total_timeout,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if doctor_probe_skipped(out):
            return 124, out + "\nTIMEOUT: appleworm-mem doctor lock wait exceeded %ss" % lock_wait
        return proc.returncode, out
    except subprocess.TimeoutExpired as e:
        out = output_text(e.stdout) + output_text(e.stderr)
        return 124, out + "\nTIMEOUT: appleworm-mem doctor exceeded %ss including lock wait" % total_timeout
    except Exception as e:
        return 1, "ERROR: appleworm-mem doctor probe failed: %s" % e


def run_audit_autoresolve(subcommand, label, timeout=60):
    """Auto-resolve ignored-submission / crash-corpus audit rows whose finding is an open escalation.

    Mirrors run_quarantine_reconcile: a deterministic mutator run in the autonomous pass so the
    matching doctor WARN clears on the next cycle without an operator record. Returns an action
    string when it resolved anything, else "".
    """
    try:
        argv = [os.path.join(ROOT, "bin", "appleworm-mem"), subcommand, "reconcile"]
        if subcommand == "crash-audit":
            argv.append("-json")
        proc = subprocess.run(
            argv,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return "%s reconcile failed: %s" % (label, (proc.stderr or "unknown error").strip()[:200])
        try:
            data = json.loads(proc.stdout)
        except Exception:
            # ignored-audit reconcile prints plain text; parse its count.
            m = re.search(r"auto-resolved\s+(\d+)", proc.stdout or "")
            resolved = int(m.group(1)) if m else 0
        else:
            resolved = int(data.get("resolved", 0))
        if resolved <= 0:
            return ""
        return "%s reconcile: auto-resolved %d row(s) already tracked by an open escalation" % (label, resolved)
    except subprocess.TimeoutExpired:
        return "%s reconcile timeout" % label
    except Exception as e:
        return "%s reconcile error: %s" % (label, e)


def run_quarantine_reconcile(timeout=60):
    """Auto-resolve quarantined packages that explicitly duplicate a sent/suppressed canonical."""
    try:
        proc = subprocess.run(
            [os.path.join(ROOT, "bin", "appleworm-mem"), "quarantine-reconcile", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return "quarantine-reconcile failed: %s" % (proc.stderr or "unknown error")
        try:
            data = json.loads(proc.stdout)
        except Exception:
            return "quarantine-reconcile output unreadable"
        resolved = int(data.get("duplicate_sent", 0)) + int(data.get("duplicate_suppressed", 0))
        # Live twins: a quarantined package with a terminal structured cause leaves its same-id live
        # submissions/ dir un-repairable (the artifact moved), where it re-ranks as package-repair
        # forever. Report those separately so the propagation stays visible, not silent.
        twins = int(data.get("live_twins_suppressed", 0))
        if resolved == 0 and twins == 0:
            return ""
        parts = []
        if resolved:
            parts.append("resolved %d duplicate packages (sent=%d suppressed=%d)" % (
                resolved, data.get("duplicate_sent", 0), data.get("duplicate_suppressed", 0)))
        if twins:
            parts.append("suppressed %d live twin(s) of terminal quarantines" % twins)
        return "quarantine-reconcile %s (scanned=%d)" % ("; ".join(parts), data.get("scanned", 0))
    except subprocess.TimeoutExpired:
        return "quarantine-reconcile timeout"
    except Exception as e:
        return "quarantine-reconcile error: %s" % e


def apple_cves_needs_diff_finding(data):
    """Structured finding for apple-cves lifecycle rot.

    The AGENTS.md needs-diff/needs-reach timeout is ledger-agnostic, but the enforcer used
    to read only the research-intel ledger. That source measures 0 cues today, so
    self_audit reported OK forever while high-signal apple-cves rows (CVE-2026-43710 HFS,
    CVSS 9.8 among them) rotted past the window unnoticed. Keys off the structured
    `apple_cves_stalled` bucket, never enforcer prose.
    """
    stalled = data.get("apple_cves_stalled")
    if stalled is None:
        return None
    scanned = int(data.get("apple_cves_scanned") or 0)
    statuses = ",".join(data.get("apple_cves_stall_statuses") or [])
    if not stalled:
        return ("OK", "apple-cves-needs-diff",
                "no high-signal apple-cves row stale past %dd (scanned=%d statuses=%s)" % (
                    int(data.get("timeout_days") or 0), scanned, statuses), "")
    top = "; ".join(
        "%s prio=%g cvss=%g status=%s age=%.0fd" % (
            r.get("lead", ""), r.get("priority", 0), r.get("cvss", 0),
            r.get("status", ""), r.get("age_days", 0))
        for r in stalled[:3])
    detail = "%d high-signal apple-cves row(s) stale past %dd (scanned=%d statuses=%s); top: %s" % (
        len(stalled), int(data.get("timeout_days") or 0), scanned, statuses, top)
    action = "apple-cves lifecycle rot: %d stale high-signal row(s); re-queue or downgrade with a build-bounded reason (top=%s)" % (
        len(stalled), stalled[0].get("lead", ""))
    return ("WARN", "apple-cves-needs-diff", detail, action)


def apple_cves_uncertified_diff_finding(data, ok=True, error=""):
    """Classify one `apple-cves audit -fix-uncertified -json` payload.

    A `diffed` row whose artifact no longer backs the certification (stale analyzer
    identity, missing kernel-level section) reads as COVERED while its bug class was
    never asked of the pair. The audit has DETECTED that since the certification landed,
    but nothing ever ran the repair, so 38 rows sat false-covered across passes and the
    same pipeline alert reprinted every cycle. This is the identical detector-without-an-
    actuator trap `apple_advisory_ingest_freshness` documents for `apple-cves sync`.

    Keys off the TYPED audit fields `uncertified_diffs` / `fixed_uncertified` only --
    never the audit's prose lines.
    """
    if not ok:
        return ("CRIT", "apple-cves-uncertified-diff",
                "apple-cves uncertified-diff actuator failed: %s" % (error or "unknown error"),
                "")
    if not isinstance(data, dict) or "uncertified_diffs" not in data:
        return ("CRIT", "apple-cves-uncertified-diff",
                "apple-cves audit emitted no typed uncertified_diffs field; false-covered rows cannot be detected",
                "")
    found = int(data.get("uncertified_diffs") or 0)
    fixed = int(data.get("fixed_uncertified") or 0)
    rows = int(data.get("rows") or 0)
    if found == 0:
        return ("OK", "apple-cves-uncertified-diff",
                "no diffed apple-cves row lost its certification (rows=%d)" % rows, "")
    if fixed == 0:
        # The detector fired and the repair changed nothing: the actuator is broken, which
        # is strictly worse than the manual state because the alert now looks serviced.
        return ("CRIT", "apple-cves-uncertified-diff",
                "%d apple-cves row(s) read COVERED on a certification their artifact no longer backs, but the -fix-uncertified actuator repaired 0 (rows=%d)" % (found, rows),
                "apple-cves uncertified-diff actuator repaired 0 of %d row(s); inspect './bin/appleworm-mem apple-cves audit -fix-uncertified'" % found)
    if fixed < found:
        # Partial drain: the actuator demoted some rows but the remainder still read
        # COVERED on a certification their artifact no longer backs. That is actionable --
        # the actuator could not keep up -- so it stays a WARN.
        stuck = found - fixed
        detail = "%d apple-cves diffed row(s) lost their artifact backing; %d demoted to needs-diff/queued-diff, %d still read COVERED (rows=%d)" % (found, fixed, stuck, rows)
        action = "apple-cves uncertified-diff: %d of %d row(s) could not be returned to needs-diff; inspect './bin/appleworm-mem apple-cves audit -fix-uncertified'" % (stuck, found)
        return ("WARN", "apple-cves-uncertified-diff", detail, action)
    # fixed == found: routine cert aging fully drained. A diffed cert legitimately ages out
    # when its artifact/differ scope changes on a build bump, and the write path gates on
    # the same predicate so rows are never spuriously re-promoted. The actuator re-queued
    # every detected row for re-diff, so this is self-healing completing, not a health
    # regression. Emitting a WARN here that then "resolves" next pass manufactured the
    # flapping cert-rot green; report OK with the drain visible in the detail.
    detail = "%d diffed apple-cves row(s) aged out and were re-queued for re-diff (routine; rows=%d)" % (fixed, rows)
    return ("OK", "apple-cves-uncertified-diff", detail, "")


def run_uncertified_diff_actuator(timeout=300):
    """Actuator for the uncertified-diff detector: demote false-covered rows every tick.

    Must run BEFORE the needs-diff timeout enforcer so a row demoted here is re-queued in
    the same pass instead of waiting a full cycle.
    """
    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return ("SKIP", "apple-cves-uncertified-diff",
                "appleworm-mem binary missing; uncertified diff certifications not inspected in this checkout", "")
    try:
        proc = subprocess.run(
            [mem, "apple-cves", "audit", "-fix-uncertified", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return apple_cves_uncertified_diff_finding(None, ok=False, error="timed out after %ss" % timeout)
    except Exception as e:
        return apple_cves_uncertified_diff_finding(None, ok=False, error=str(e))
    if proc.returncode != 0:
        return apple_cves_uncertified_diff_finding(
            None, ok=False, error=((proc.stderr or proc.stdout or "").strip()[:240] or "exit %d" % proc.returncode))
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception as e:
        return apple_cves_uncertified_diff_finding(None, ok=False, error="unparseable audit JSON: %s" % e)
    return apple_cves_uncertified_diff_finding(data)


def apple_cves_miss_review_actuator_finding(data, ok=True, error=""):
    """Classify one `apple-cves audit -fix-miss-review -json` payload.

    The miss-review backlog pages whenever any required group remains. The
    actuator closes groups whose status already answers the retrospective
    question (covered/dead/diffed, or blocked on catalog-miss/cache/infra).
    A CRIT means the actuator itself failed; a WARN means it ran but could not
    keep up; OK means it drained the deterministic backlog this pass.
    """
    if not ok:
        return ("CRIT", "apple-cve-miss-review-actuator",
                "apple-cves miss-review actuator failed: %s" % (error or "unknown error"), "")
    if not isinstance(data, dict) or "miss_review_required" not in data:
        return ("CRIT", "apple-cve-miss-review-actuator",
                "apple-cves audit emitted no typed miss_review_required field; deterministic backlog cannot be measured", "")
    required = int(data.get("miss_review_required") or 0)
    fixed = int(data.get("fixed_miss_review") or 0)
    if fixed > 0:
        return ("OK", "apple-cve-miss-review-actuator",
                "miss-review actuator closed %d deterministic group row(s); %d required row(s) remain" % (fixed, required),
                "")
    return ("OK", "apple-cve-miss-review-actuator",
            "miss-review deterministic backlog unchanged: %d required row(s)" % required, "")


def _miss_review_actuator_error_tail(proc):
    """Last non-progress stderr line (progress lines start with 'fixed miss-review'), else stdout, else exit code."""
    lines = [l.strip() for l in (proc.stderr or "").splitlines() if l.strip()]
    real = [l for l in lines if not l.startswith("fixed miss-review")]
    text = (real or lines or [(proc.stdout or "").strip()])[-1]
    return text[:240] or "exit %d" % proc.returncode


def run_apple_cve_miss_review_actuator(timeout=900):
    """Actuator for deterministic miss-review backlog: close resolved/environmental groups."""
    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return ("SKIP", "apple-cve-miss-review-actuator",
                "appleworm-mem binary missing; miss-review actuator not inspected in this checkout", "")
    try:
        proc = subprocess.run(
            [mem, "apple-cves", "audit", "-fix-miss-review", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return apple_cves_miss_review_actuator_finding(None, ok=False, error="timed out after %ss" % timeout)
    except Exception as e:
        return apple_cves_miss_review_actuator_finding(None, ok=False, error=str(e))
    if proc.returncode == 75:  # EX_TEMPFAIL: typed SQLITE_BUSY contention, progress kept
        return ("WARN", "apple-cve-miss-review-actuator",
                "miss-review actuator hit transient store contention (exit 75); committed progress kept, retry next pass", "")
    if proc.returncode != 0:
        return apple_cves_miss_review_actuator_finding(
            None, ok=False, error=_miss_review_actuator_error_tail(proc))
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception as e:
        return apple_cves_miss_review_actuator_finding(None, ok=False, error="unparseable audit JSON: %s" % e)
    return apple_cves_miss_review_actuator_finding(data)


def run_package_hold_timeout_enforcer(timeout=120):
    """Surface finished packages parked in a stale hold (AGENTS.md: deferred primitives rot).

    Returns (level, key, detail, action). Never auto-ships and never auto-closes: shipping
    is an operator decision. It only makes the stale hold visible so it cannot rot silently,
    as a submitted-surface package did for 8 days on 2026-09-17.
    """
    if not os.path.exists(PACKAGE_HOLD_ENFORCER):
        return ("SKIP", "package-hold-timeout", "enforcer script missing: %s" % PACKAGE_HOLD_ENFORCER, "")
    try:
        proc = subprocess.run(
            [sys.executable, PACKAGE_HOLD_ENFORCER],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
        summary = (proc.stderr or "").strip().splitlines()[-1] if proc.stderr else ""
        try:
            data = json.loads(proc.stdout or "{}")
        except Exception:
            data = {}
        if proc.returncode != 0:
            return ("CRIT", "package-hold-timeout", "package-hold enforcer failed: %s" % (summary or proc.stderr), "")
        expired = data.get("expired", [])
        errors = data.get("errors", [])
        if not expired:
            # No stale holds at all: healthy. An unreadable/undated ledger surfaces as
            # errors, which is code/infra health, not operator backlog -- keep it WARN.
            if errors:
                return ("WARN", "package-hold-timeout", summary, "package-hold enforcer errors: %d row(s)" % len(errors))
            return ("OK", "package-hold-timeout", summary, "")
        # Any expired hold is un-shipped operator work. "routed" only queues the package
        # for typed upgrade work; it never ships and never closes, so a routed hold is
        # still rotting past the window -- the exact silent rot this enforcer exists to
        # surface. Flipping to OK when every expired hold is routed re-hid the backlog and
        # produced the flapping green (routed->OK->resolved, next hold->WARN, ...). A
        # routed-but-unshipped hold therefore keeps a sustained WARN until it is actually
        # gone. Combined with the stable per-key identity, the queue pages once and holds
        # instead of flapping. OK is reached ONLY when there are zero expired holds.
        unrouted = [e for e in expired if not e.get("routed")]
        ship_or_close = [e for e in unrouted if e.get("decision_required") == "ship-or-close"]
        submitted_matches = [e for e in unrouted if e.get("decision_required") == "verify-already-submitted"]
        actionability = data.get("expired_by_actionability") or {}
        autonomous_unrouted = [e for e in expired if e.get("actionability") == "autonomous-expired-unrouted"]
        autonomous_routed = [e for e in expired if e.get("actionability") == "autonomous-expired-routed"]
        operator_untyped = [e for e in expired if e.get("actionability") == "operator-expired-untyped"]
        operator_typed = [e for e in expired if e.get("actionability") == "operator-expired-typed"]
        analysis_feasible = [e for e in expired if e.get("autonomous_analysis_feasible")]
        if ship_or_close:
            action = "package-hold timeout: %d evidence-complete package(s) need a ship-or-close decision (%s)" % (
                len(ship_or_close), ", ".join(e["package"] for e in ship_or_close[:3]))
        elif submitted_matches:
            action = "package-hold timeout: %d stale package(s) match submitted-surfaces; verify duplicate state (%s)" % (
                len(submitted_matches), ", ".join(e["package"] for e in submitted_matches[:3]))
        elif autonomous_unrouted:
            action = "package-hold timeout: %d autonomous stale hold(s) need package-upgrade routing (%s)" % (
                len(autonomous_unrouted), ", ".join(e["package"] for e in autonomous_unrouted[:3]))
        elif autonomous_routed:
            action = "package-hold timeout: %d autonomous routed hold(s) still un-shipped; complete or close (%s)" % (
                len(autonomous_routed), ", ".join(e["package"] for e in autonomous_routed[:3]))
        elif analysis_feasible:
            action = "package-hold timeout: %d stale hold(s) have an unscheduled autonomous current-build diff; run the static leaf diff to resolve patched-vs-reachable before any seat-gated capture (%s)" % (
                len(analysis_feasible), ", ".join(e["package"] for e in analysis_feasible[:3]))
        elif operator_untyped:
            action = "package-hold timeout: %d operator-owned stale hold(s) missing blocker_class/next_action (%s)" % (
                len(operator_untyped), ", ".join(e["package"] for e in operator_untyped[:3]))
        elif operator_typed:
            action = "package-hold timeout: %d operator-owned typed/manual hold(s) await operator decision (%s)" % (
                len(operator_typed), ", ".join(e["package"] for e in operator_typed[:3]))
        elif unrouted:
            action = "package-hold timeout: %d stale hold(s) need completion or closure" % len(unrouted)
        else:
            action = "package-hold timeout: %d routed hold(s) still un-shipped; ship or close (routing is not resolution)" % len(expired)
        if errors:
            action += " (+%d enforcer error row(s))" % len(errors)
        return ("WARN", "package-hold-timeout", summary, action)
    except subprocess.TimeoutExpired:
        return ("WARN", "package-hold-timeout", "package-hold enforcer timed out after %ds" % timeout, "")
    except Exception as exc:
        return ("WARN", "package-hold-timeout", "package-hold enforcer error: %s" % exc, "")


def run_submitted_surface_recording_enforcer(timeout=300):
    """Ensure every submitted/sent package is recorded in the submitted-surfaces ledger.

    Returns (level, key, detail, action). data/submitted_surfaces.json is a projection of
    surface/submitted events; an out-of-band upload that never ran the loop's submit path
    (OE90000000079, 2026-09-26) emits no event, so the arm stays huntable and the finding
    re-ranks + re-packages under a drifted surface. The enforcer auto-records the missing
    event keyed on the package's stable Lead + surface alias so a later strategy rename still
    dedups. It never invents an identity: a package advertising no typed Lead/surface is
    surfaced for the operator, not guessed from prose.
    """
    if not os.path.exists(SUBMITTED_SURFACE_ENFORCER):
        return ("SKIP", "submitted-surface-recording", "enforcer script missing: %s" % SUBMITTED_SURFACE_ENFORCER, "")
    try:
        proc = subprocess.run(
            [sys.executable, SUBMITTED_SURFACE_ENFORCER],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
        summary = (proc.stderr or "").strip().splitlines()[-1] if proc.stderr else ""
        try:
            data = json.loads(proc.stdout or "{}")
        except Exception:
            data = {}
        if proc.returncode != 0:
            return ("CRIT", "submitted-surface-recording", "submitted-surface enforcer failed: %s" % (summary or proc.stderr), "")
        backfilled = data.get("backfilled", [])
        unrecorded = data.get("unrecorded", [])
        missing = data.get("missing_identity", [])
        errors = data.get("errors", [])
        if backfilled:
            pkgs = sorted({b.get("package") for b in backfilled if b.get("package")})
            action = ("submitted-surface recording: auto-recorded %d token(s) for %d submitted package(s) missing "
                      "from the ledger (%s); confirm the ticket" % (len(backfilled), len(pkgs), ", ".join(pkgs[:3])))
            return ("WARN", "submitted-surface-recording", summary, action)
        if missing:
            action = ("submitted-surface recording: %d submitted package(s) advertise no typed Lead/surface to key on "
                      "(%s); stamp a Lead so dedup survives strategy renames" % (
                          len(missing), ", ".join(m.get("package", "?") for m in missing[:3])))
            return ("WARN", "submitted-surface-recording", summary, action)
        if unrecorded:
            action = ("submitted-surface recording: %d submitted package(s) absent from the ledger, autorecord off "
                      "(%s)" % (len(unrecorded), ", ".join(u.get("package", "?") for u in unrecorded[:3])))
            return ("WARN", "submitted-surface-recording", summary, action)
        if errors:
            return ("WARN", "submitted-surface-recording", summary, "submitted-surface enforcer errors: %d row(s)" % len(errors))
        return ("OK", "submitted-surface-recording", summary, "")
    except subprocess.TimeoutExpired:
        return ("WARN", "submitted-surface-recording", "submitted-surface enforcer timed out after %ds" % timeout, "")
    except Exception as exc:
        return ("WARN", "submitted-surface-recording", "submitted-surface enforcer error: %s" % exc, "")


def run_research_intel_feed_ingest(timeout=300):
    """Poll the external research-intel feed sources and append new cues to the manifest.

    `research-intel feed` (RSS/Atom/page/GitHub/GitHub-search sources) existed, but nothing
    scheduled it and its output never reached the manifest, so a new public write-up only
    entered APPLEWORM by hand (2026-10-21 SPTM repo). Returns one (level, key, detail, action).
    """
    key = "research-intel-feed"
    try:
        proc = subprocess.run(
            [APPLEWORM_MEM, "research-intel", "feed", "-merge", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ("WARN", key, "research-intel feed ingest timed out after %ss (transient; retry next interval)" % timeout, "")
    except Exception as e:
        return ("WARN", key, "research-intel feed ingest exception: %s" % e, "")
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception:
        data = {}
    errors = [str(e) for e in (data.get("errors") or [])]
    cues_added = int(data.get("cues_added") or 0)
    counts = "sources_fetched=%d items_seen=%d sources_added=%d cues_added=%d" % (
        int(data.get("sources_fetched") or 0),
        int(data.get("items_seen") or 0),
        int(data.get("sources_added") or 0),
        cues_added,
    )
    if proc.returncode != 0:
        first = errors[0] if errors else ((proc.stderr or proc.stdout or "").strip().splitlines() or ["no output"])[0]
        return ("WARN", key, "research-intel feed ingest failed (exit %d): %s; %s" % (proc.returncode, first, counts), "")
    action = "research-intel feed merged: %s" % counts if cues_added else ""
    if errors:
        return ("WARN", key, "%s; %d source error(s): %s" % (counts, len(errors), "; ".join(errors[:3])), action)
    return ("OK", key, counts, action)


def run_research_intel_apple_cves_projection(timeout=300):
    """Reproject cve.db -> apple_research_intel.json on its own cadence.

    The manifest is a DERIVED CACHE of the CVE store. Its only reprojector was the
    `apple-cves sync` feed branch, selected by the overseer's advisoryIngestAutoSync, which
    early-returns when missing_count<=0 AND stale_count<=0 -- i.e. it fires on PUBLICATION,
    not on row mutation. A store whose rows keep changing status without a new advisory
    (diff / diffed / taxonomy repair: the normal case) therefore left the manifest frozen.
    Measured on the runtime host 2026-10-27: the gate was closed (missing=0 stale=0) while
    cve.db kept advancing, one dry-run found 179 shared cues whose row status had moved to
    `diffed` while the cue still said `new`, and `research-intel leads` filters on exactly
    that cue status -- so the drift silently changed which work surfaced.

    Runs the projection as a GENERATOR pass (MergeGeneratedSourceRetiring, retirement scoped
    to rows examined this pass), never a replace, so a windowed/partial store cannot delete
    historical cues. Reads the typed churn counters: a pure status resync reports
    cues_added=0 and is still real work, which the old `new_cues`-only signal could not show.
    """
    key = "research-intel-apple-cves-projection"
    try:
        proc = subprocess.run(
            [APPLEWORM_MEM, "research-intel", "feed", "-source", "apple-cves", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ("WARN", key, "apple-cves projection timed out after %ss (transient; retry next interval)" % timeout, "")
    except Exception as e:
        return ("WARN", key, "apple-cves projection exception: %s" % e, "")
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception:
        data = {}
    counts = "rows_seen=%d cues_added=%d cues_updated=%d cues_retired=%d" % (
        int(data.get("rows_seen") or 0),
        int(data.get("cues_added") or 0),
        int(data.get("cues_updated") or 0),
        int(data.get("cues_retired") or 0),
    )
    if proc.returncode != 0:
        first = (proc.stderr or proc.stdout or "").strip().splitlines() or ["no output"]
        return ("WARN", key, "apple-cves projection failed (exit %d): %s; %s" % (proc.returncode, first[0], counts), "")
    changed = int(data.get("cues_updated") or 0) + int(data.get("cues_added") or 0) + int(data.get("cues_retired") or 0)
    action = "research-intel apple-cves reprojected: %s" % counts if changed else ""
    return ("OK", key, counts, action)


def run_incomplete_fix_scan_enforcer(timeout=300):
    """Offline incomplete-fix back-version byte-signature scan (AGENTS.md: "set up to find
    these going back versions"). Runs scripts/enforce_incomplete_fix_scan.py, which drives the
    manifest-driven batch scanner over every cached kernelcache and surfaces any post-fix build
    still carrying a patched leaf's OLD vulnerable byte signature (an incomplete-fix 0-day
    candidate: a copy Apple missed). Non-hunt-path (manifest + cached caches only); best-effort
    (the enforcer always exits 0 and conveys status via JSON). Returns one (level, key, detail,
    action) finding."""
    if not os.path.exists(INCOMPLETE_FIX_SCAN_ENFORCER):
        return ("SKIP", "incomplete-fix-scan", "enforcer script missing: %s" % INCOMPLETE_FIX_SCAN_ENFORCER, "")
    try:
        proc = subprocess.run(
            [sys.executable, INCOMPLETE_FIX_SCAN_ENFORCER],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
        try:
            data = json.loads(proc.stdout or "{}")
        except Exception:
            data = {}
        summary = data.get("summary") or ((proc.stderr or "").strip().splitlines()[:1] or [""])[0]
        if proc.returncode != 0:
            return ("WARN", "incomplete-fix-scan", "incomplete-fix scan enforcer exit %d: %s" % (proc.returncode, summary), "")
        status = (data.get("status") or "").lower()
        if status == "candidate":
            action = "incomplete-fix 0-day candidate(s): confirm byte-sig provenance + seed priority>=100 research-intel lead (%s)" % summary
            return ("WARN", "incomplete-fix-scan", summary, action)
        if status == "error":
            return ("WARN", "incomplete-fix-scan", summary, "")
        if status == "skip":
            return ("SKIP", "incomplete-fix-scan", summary, "")
        return ("OK", "incomplete-fix-scan", summary or "incomplete-fix back-version scan clean", "")
    except subprocess.TimeoutExpired:
        return ("WARN", "incomplete-fix-scan", "incomplete-fix scan enforcer timed out after %ss (transient; retry next interval)" % timeout, "")
    except Exception as e:
        return ("WARN", "incomplete-fix-scan", "incomplete-fix scan enforcer exception: %s" % e, "")


def run_new_helper_revert_enforcer(timeout=300):
    """Complementary back-version scan (AGENTS.md "set up to find these going back versions").
    Runs scripts/enforce_new_helper_revert_scan.py: finds a security helper ADDED in a
    same-major release but GONE by the newest cached build of that major (a dropped/reverted
    guard the kernel-func-diff "module grew" feed and the byte-sig scanner are blind to). nm
    text-symbol set algebra over cached kernelcaches, no disasm; non-hunt-path. Verified
    instance: smbfs _smb_symlink_target_is_unsafe. Best-effort; one (level,key,detail,action)."""
    if not os.path.exists(NEW_HELPER_REVERT_ENFORCER):
        return ("SKIP", "new-helper-revert-scan", "enforcer script missing: %s" % NEW_HELPER_REVERT_ENFORCER, "")
    try:
        proc = subprocess.run(
            [sys.executable, NEW_HELPER_REVERT_ENFORCER],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
        try:
            data = json.loads(proc.stdout or "{}")
        except Exception:
            data = {}
        summary = data.get("summary") or ((proc.stderr or "").strip().splitlines()[:1] or [""])[0]
        if proc.returncode != 0:
            return ("WARN", "new-helper-revert-scan", "new-helper-revert enforcer exit %d: %s" % (proc.returncode, summary), "")
        status = (data.get("status") or "").lower()
        if status == "candidate":
            action = ("new-helper-revert candidate(s) -- a dropped security guard the GREW feed misses: "
                      "confirm the symbol is genuinely removed (not inlined/renamed) across old/fix/newest, "
                      "then record a lead via appleworm-mem observe + pursue Gate-0 runtime (%s)" % summary)
            return ("WARN", "new-helper-revert-scan", summary, action)
        if status == "error":
            return ("WARN", "new-helper-revert-scan", summary, "")
        if status == "skip":
            return ("SKIP", "new-helper-revert-scan", summary, "")
        return ("OK", "new-helper-revert-scan", summary or "new-helper-revert scan clean", "")
    except subprocess.TimeoutExpired:
        return ("WARN", "new-helper-revert-scan", "new-helper-revert enforcer timed out after %ss (transient; retry next interval)" % timeout, "")
    except Exception as e:
        return ("WARN", "new-helper-revert-scan", "new-helper-revert enforcer exception: %s" % e, "")


def run_needs_diff_timeout_enforcer(timeout=180):
    """Enforce AGENTS.md needs-diff timeout across every typed lifecycle ledger.

    Returns a LIST of (level, key, detail, action) findings -- one per ledger source --
    because the rule covers more than one ledger and a single tuple structurally hid the
    second one.
    """
    if not os.path.exists(NEEDS_DIFF_ENFORCER):
        return [("SKIP", "research-intel-needs-diff", "enforcer script missing: %s" % NEEDS_DIFF_ENFORCER, "")]
    try:
        proc = subprocess.run(
            [sys.executable, NEEDS_DIFF_ENFORCER],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        # The script prints JSON to stdout and a one-line summary to stderr.
        summary = (proc.stderr or "").strip().splitlines()[0] if proc.stderr else ""
        try:
            data = json.loads(proc.stdout or "{}")
        except Exception:
            data = {}
        if proc.returncode != 0:
            return [("CRIT", "research-intel-needs-diff", "needs-diff enforcer failed: %s" % (summary or proc.stdout or proc.stderr), "")]
        promoted = len(data.get("promoted", []))
        reopened = len(data.get("reopened", []))
        deferred = len(data.get("deferred", []))
        errors = len(data.get("errors", []))
        skipped = len(data.get("skipped", []))
        if errors:
            return [("CRIT", "research-intel-needs-diff", "needs-diff enforcer errors on %d cue(s): %s" % (errors, summary), "")]
        if promoted or deferred or reopened:
            action = "needs-diff timeout enforced: %s" % summary
            research = ("WARN", "research-intel-needs-diff", "%s (promoted=%d reopened=%d deferred=%d skipped=%d)" % (summary, promoted, reopened, deferred, skipped), action)
        else:
            research = ("OK", "research-intel-needs-diff", "%s (skipped=%d)" % (summary, skipped), "")
        out = [research]
        apple = apple_cves_needs_diff_finding(data)
        if apple:
            out.append(apple)
        return out
    except subprocess.TimeoutExpired:
        # A subprocess timeout here is transient host-load/CLI-lock contention, not
        # needs-diff rot: the enforcer completes well under budget when idle (~41s vs
        # the 180s cap) and runs again every hour, so a killed run self-heals next tick.
        # Treat it as WARN + retry, matching the sibling run_package_hold_timeout_enforcer;
        # a genuine failure (nonzero exit or per-cue errors above) still returns CRIT so a
        # real rot is not masked by a transient timeout.
        return [("WARN", "research-intel-needs-diff", "needs-diff enforcer timed out after %ss (transient; retry next tick)" % timeout, "")]
    except Exception as e:
        return [("CRIT", "research-intel-needs-diff", "needs-diff enforcer exception: %s" % e, "")]


ADVISORY_FRESHNESS_WINDOW_DAYS = int(os.environ.get("APPLEWORM_ADVISORY_FRESHNESS_WINDOW_DAYS", "180"))
ADVISORY_FRESHNESS_OFFLINE_MAX_AGE_DAYS = float(os.environ.get("APPLEWORM_ADVISORY_FRESHNESS_OFFLINE_MAX_AGE_DAYS", "45"))


def apple_advisory_ingest_freshness(timeout=90):
    """Is the Apple advisory FEED itself still running?

    `apple-cves sync` used to be a manual CLI command with nothing scheduling it -- this
    detector had no actuator, so it printed CRIT for 22 days while the feed stayed blind.
    runner/overseer.mjs advisoryIngestAutoSync() is now that actuator: it keys off the same
    typed missing_count below and re-probes this oracle after syncing. A CRIT here therefore
    now means the actuator itself is failing (offline index, sync error, kill switch), not
    that a human forgot to run a command. When it quietly
    stopped, the store's newest advisory sat at macOS 26.6 (27 Jul 2026) while Apple had
    already shipped 26.6.1 and 26.6.2 -- so the CVE-variant lane, the research-intel cues
    and the miss-review lane were all structurally blind to CVE-2026-65346 (ImageIO
    CGImageCreateByScaling integer overflow) and CVE-2026-65347. Every existing apple-cves
    audit measured whether ALREADY-INGESTED rows rot; none measured whether new rows were
    still arriving, so the loop reported healthy while going blind.

    Keys off the typed `missing_count` from `apple-cves index-lag -json`, never prose.
    One HTTP fetch of the index page; individual advisories are not fetched.
    """
    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return "SKIP", "apple-advisory-freshness", "appleworm-mem binary missing; advisory ingest freshness not inspected in this checkout", ""
    try:
        proc = subprocess.run(
            [mem, "apple-cves", "index-lag", "-product", "all",
             "-since-days", str(ADVISORY_FRESHNESS_WINDOW_DAYS), "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return _advisory_freshness_offline("index-lag failed: %s" % ((proc.stderr or proc.stdout or "").strip()[:200] or "unknown error"))
        data = json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        return _advisory_freshness_offline("index-lag timed out after %ss" % timeout)
    except Exception as e:
        return _advisory_freshness_offline("index-lag unavailable: %s" % e)

    missing = data.get("missing") or []
    missing_count = int(data.get("missing_count") or 0)
    stored = int(data.get("stored_releases") or 0)
    newest = data.get("newest_stored_release_date") or "none"
    age = float(data.get("newest_stored_age_days") or 0)
    if missing_count <= 0:
        return ("OK", "apple-advisory-freshness",
                "advisory ingest current: stored=%d newest=%s (age %.0fd) within %dd window" % (
                    stored, newest, age, ADVISORY_FRESHNESS_WINDOW_DAYS), "")
    top = "; ".join("%s (%s)" % (m.get("title", ""), m.get("release_date", "")) for m in missing[:3])
    detail = ("advisory ingest STALE: %d advisory(ies) in Apple's index from the last %dd were never "
              "ingested (stored=%d newest=%s age %.0fd); top: %s" % (
                  missing_count, ADVISORY_FRESHNESS_WINDOW_DAYS, stored, newest, age, top))
    action = ("Apple advisory feed is blind for %d release(s): run "
              "'./bin/appleworm-mem apple-cves sync -product all -since-days %d', then re-diff the "
              "affected build pairs. A stale feed hides whole CVE families from the variant lane "
              "(this is how CVE-2026-65346 was missed)." % (missing_count, ADVISORY_FRESHNESS_WINDOW_DAYS))
    return "CRIT", "apple-advisory-freshness", detail, action


def variant_target_coverage(timeout=60):
    """Can the diff lane actually STAGE the pairs the advisory feed named?

    A fresh advisory is useless if its build has no IPSW target row: the pair is not
    merely un-diffed, it is unstageable. macOS Tahoe 26.6.2 (25G83) -- the build that
    fixed CVE-2026-65346 -- had no row at all, so the 25G76 -> 25G83 diff could never
    have been scheduled even if something had asked for it.

    Read-only (`--check`): reports the gap, never resolves over the network from the audit.
    runner/overseer.mjs variantTargetMapAutoResolve() owns the resolve side and runs right
    after the advisory ingest, because a freshly ingested advisory is exactly the one most
    likely to lack a target row. Versions AppleDB ships no restore image for are recorded in
    data/intel/variant_target_no_restore_image.json so this gate cannot stay permanently red.
    """
    script = os.path.join(ROOT, "scripts", "sync_variant_targets_from_advisories.py")
    if not os.path.exists(script):
        return "SKIP", "variant-target-coverage", "target-sync script missing: %s" % script, ""
    try:
        proc = subprocess.run(
            [sys.executable, script, "--check", "--json",
             "--window-days", str(ADVISORY_FRESHNESS_WINDOW_DAYS)],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout)
        data = json.loads(proc.stdout or "{}")
    except Exception as e:
        return "WARN", "variant-target-coverage", "variant target coverage probe failed: %s" % e, ""
    missing = data.get("missing") or []
    if not missing:
        return ("OK", "variant-target-coverage",
                "every macOS advisory in the last %dd has an IPSW target row (%d known)" % (
                    ADVISORY_FRESHNESS_WINDOW_DAYS, int(data.get("target_versions") or 0)), "")
    names = ", ".join(m.get("version", "") for m in missing[:5])
    detail = "%d advisory version(s) have no IPSW target row, so their diff pair cannot be staged: %s" % (
        len(missing), names)
    action = ("variant target map trails the advisory feed: run "
              "'python3 scripts/sync_variant_targets_from_advisories.py' to resolve %d missing "
              "build(s). Without a target row the N-1/N pair is unstageable and the CVE cannot "
              "be diffed at all." % len(missing))
    return "WARN", "variant-target-coverage", detail, action

VARIANT_STAGE_BLOCKED_GLOB = "*-stage-blocked-*.json"


def _variant_stage_blocked_legacy(now_ts=None):
    """Did a variant staging lane silently stop staging on a host resource floor?

    scripts/variant-stage.sh and scripts/variant-kernel-stage.sh used to `exit 0` when the free
    disk floor was not met, so scripts/variant-autostage.sh logged `OK: macos-variant-stage` for
    199 consecutive macOS passes (2026-07-23 -> 2026-09-10) in which nothing staged at all. The
    lane looked healthy everywhere a human or the overseer prompt would look, while typed variant
    demand re-admitted the same builds every pass and the open escalations blamed a manifest row
    that already existed. That is exactly the pipeline contradiction this audit exists to catch.

    The stagers now drop a typed marker naming the platform, the deficit, and the exact builds
    they refused to stage, and retract it on the first pass that completes. Structured signal,
    not substring matching of a log file (AGENTS.md).
    """
    import glob as _glob
    work = os.path.join(ROOT, "work")
    markers = sorted(_glob.glob(os.path.join(work, VARIANT_STAGE_BLOCKED_GLOB)))
    blocked = []
    for path in markers:
        try:
            with open(path) as fh:
                doc = json.load(fh)
        except Exception:
            continue
        if int(doc.get("blocked_count") or 0) <= 0:
            continue
        doc["_path"] = path
        blocked.append(doc)
    if not blocked:
        return ("OK", "variant-stage-blocked",
                "no variant staging lane is blocked on a host resource floor", "", {})

    now_ts = now_ts if now_ts is not None else time.time()
    lanes = []
    worst_deficit = 0
    oldest_age_h = 0
    meta_lanes = []
    for doc in blocked:
        lane = str(doc.get("lane") or "variant-stage")
        platform = str(doc.get("platform") or "")
        deficit = int(doc.get("deficit_gb") or 0)
        count = int(doc.get("blocked_count") or 0)
        age_h = int(max(0, now_ts - int(doc.get("generated_unix") or 0)) // 3600)
        worst_deficit = max(worst_deficit, deficit)
        oldest_age_h = max(oldest_age_h, age_h)
        builds = [str(b.get("build") or "") for b in (doc.get("blocked_builds") or [])]
        lanes.append("%s/%s: %d build(s) blocked (free %dGB, floor %dGB, short %dGB, %dh ago): %s" % (
            lane, platform, count, int(doc.get("free_gb") or 0), int(doc.get("floor_gb") or 0),
            deficit, age_h, ", ".join(builds[:6]) or "unnamed"))
        meta_lanes.append({
            "lane": lane, "platform": platform, "blocked_count": count,
            "free_gb": int(doc.get("free_gb") or 0), "floor_gb": int(doc.get("floor_gb") or 0),
            "deficit_gb": deficit, "age_hours": age_h, "builds": builds,
            "reasons": doc.get("reasons") or [], "marker": doc.get("_path", ""),
        })

    detail = "%d variant staging lane(s) refused to stage on a host resource floor: %s" % (
        len(blocked), " | ".join(lanes))
    action = ("The variant diff lane is producing no new inputs. Free disk on "
              "/System/Volumes/Data (short %dGB at the worst lane) with "
              "'./bin/appleworm-mem disk prune' and 'python3 scripts/variant-cache-maintenance.py', or "
              "lower the lane floor deliberately via APPLEWORM_MACOS_STAGE_MIN_FREE_GB / "
              "APPLEWORM_MOBILE_STAGE_MIN_FREE_GB. Until then every build named in the marker is "
              "undiffable and typed variant demand will keep re-admitting it." % worst_deficit)
    # A lane blocked for over a day is not a transient dip; the whole variant arm is dark.
    level = "CRIT" if oldest_age_h >= 24 else "WARN"
    return level, "variant-stage-blocked", detail, action, {"lanes": meta_lanes}


VARIANT_STAGE_RESOURCE_REASONS = {"disk-floor", "memory-pressure"}
VARIANT_STAGE_EXTERNAL_SOURCE_REASONS = {
    "catalog-miss",
    "softwareupdate-fetch",
    "softwareupdate-mismatch",
    "upstream-embargoed",
}
VARIANT_AUTOSTAGE_ACTIVE_LOG_WINDOW_SEC = int(os.environ.get("APPLEWORM_VARIANT_AUTOSTAGE_ACTIVE_LOG_WINDOW_SEC", "21600"))


def _variant_autostage_active_context(now_ts=None):
    """Return (active, detail) for an in-flight autostage pass with progress."""
    lockdir = os.path.join(ROOT, "work", "variant-autostage.lock")
    if not os.path.isdir(lockdir):
        return False, ""
    # A dead owner's lock is not activity: the no-op runs it causes ("another variant-autostage
    # owns ...; no-op") keep touching the log, which otherwise reads as recent progress.
    try:
        with open(os.path.join(lockdir, "owner.pid")) as fh:
            owner_pid = int(fh.read().strip() or "0")
    except (OSError, ValueError):
        owner_pid = 0
    if owner_pid > 0:
        try:
            os.kill(owner_pid, 0)
        except ProcessLookupError:
            return False, "variant-autostage lock held by dead owner pid=%d" % owner_pid
        except PermissionError:
            pass
    supervision_path = os.path.join(ROOT, "data", "learning", "variant_autostage_supervision.json")
    try:
        with open(supervision_path) as fh:
            supervision = json.load(fh)
        if supervision.get("active") is True and supervision.get("stale") is True:
            return False, "variant-autostage demand supervision is stale"
    except (OSError, ValueError, TypeError):
        pass
    now_ts = now_ts if now_ts is not None else time.time()
    log_path = os.path.join(ROOT, "logs", "variant-autostage.log")
    try:
        age = max(0, int(now_ts - os.path.getmtime(log_path)))
        if age <= VARIANT_AUTOSTAGE_ACTIVE_LOG_WINDOW_SEC:
            return True, "variant-autostage lock held; log updated %ds ago" % age
    except OSError:
        pass
    try:
        proc = subprocess.run(
            ["/bin/ps", "-axo", "pid,ppid,state,etime,pcpu,command"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode == 0:
            lines = [ln for ln in proc.stdout.splitlines()
                     if "variant-autostage.sh" in ln or "ipsw dsc disass" in ln]
            if lines:
                return True, "variant-autostage lock held; live worker process observed"
    except Exception:
        pass
    return False, "variant-autostage lock held but no recent log/process progress"


def _variant_stage_marker_reasons(doc):
    reasons = doc.get("reasons") or []
    if not reasons:
        reasons = [
            str(b.get("reason") or "")
            for b in (doc.get("blocked_builds") or [])
            if isinstance(b, dict)
        ]
    return sorted({str(reason or "unknown") for reason in reasons})


def _variant_stage_marker_unix(doc, path):
    """Return (unix_ts, source) for a stage-blocked marker.

    Producers (appleworm-mem variant-full-installer-stage, variant-stage.sh) stamp
    generated_unix. A marker written by any other hand lacks it; reading the
    missing field as 0 turned a 3h-old marker into a 56-year-old CRIT while the
    Go loader ignored the same file as invalid. Fall back to generated_at, then
    the file mtime, and report which source was used so the lane is typed as an
    unproduced marker instead of an ageless one.
    """
    try:
        ts = int(doc.get("generated_unix") or 0)
    except (TypeError, ValueError):
        ts = 0
    if ts > 0:
        return ts, "generated_unix"
    raw = str(doc.get("generated_at") or "").strip()
    if raw:
        try:
            parsed = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=datetime.timezone.utc)
            return int(parsed.timestamp()), "generated_at"
        except ValueError:
            pass
    try:
        return int(os.path.getmtime(path)), "mtime"
    except OSError:
        return 0, "none"


def variant_stage_blocked(now_ts=None):
    """Typed variant staging blockers: resource floor and source/materialization are different."""
    import glob as _glob
    work = os.path.join(ROOT, "work")
    markers = sorted(_glob.glob(os.path.join(work, VARIANT_STAGE_BLOCKED_GLOB)))
    blocked = []
    live_stage_disk_free_gb = None
    for path in markers:
        try:
            with open(path) as fh:
                doc = json.load(fh)
        except Exception:
            continue
        if int(doc.get("blocked_count") or 0) <= 0:
            continue
        doc["_path"] = path
        reasons = _variant_stage_marker_reasons(doc)
        if reasons == ["disk-floor"]:
            floor_gb = int(doc.get("floor_gb") or 0)
            if floor_gb > 0:
                if live_stage_disk_free_gb is None:
                    live_stage_disk_free_gb = disk_free_gb()
                if live_stage_disk_free_gb >= floor_gb:
                    try:
                        os.unlink(path)
                    except OSError:
                        pass
                    continue
        blocked.append(doc)
    if not blocked:
        return ("OK", "variant-stage-blocked",
                "no variant staging/source lane blocked", "", {})

    now_ts = now_ts if now_ts is not None else time.time()
    lanes = []
    resource_lanes = []
    source_lanes = []
    external_source_lanes = []
    worst_deficit = 0
    oldest_age_h = 0
    meta_lanes = []
    unproduced_lanes = []
    for doc in blocked:
        lane = str(doc.get("lane") or "variant-stage")
        platform = str(doc.get("platform") or "")
        deficit = int(doc.get("deficit_gb") or 0)
        count = int(doc.get("blocked_count") or 0)
        marker_ts, ts_source = _variant_stage_marker_unix(doc, doc.get("_path", ""))
        age_h = int(max(0, now_ts - marker_ts) // 3600) if marker_ts > 0 else 0
        if ts_source != "generated_unix":
            unproduced_lanes.append(lane)
        reasons = _variant_stage_marker_reasons(doc)
        reason_text = ",".join(reasons) or "unknown"
        worst_deficit = max(worst_deficit, deficit)
        oldest_age_h = max(oldest_age_h, age_h)
        builds = [str(b.get("build") or "") for b in (doc.get("blocked_builds") or [])]
        lane_text = (
            "%s/%s: %d build(s) blocked (reasons=%s, free %dGB, floor %dGB, short %dGB, %dh ago): %s"
            % (
                lane, platform, count, reason_text, int(doc.get("free_gb") or 0),
                int(doc.get("floor_gb") or 0), deficit, age_h,
                ", ".join(builds[:6]) or "unnamed",
            )
        )
        lanes.append(lane_text)
        if reasons and all(reason in VARIANT_STAGE_RESOURCE_REASONS for reason in reasons):
            resource_lanes.append(lane_text)
        elif reasons and all(reason in VARIANT_STAGE_EXTERNAL_SOURCE_REASONS for reason in reasons):
            external_source_lanes.append(lane_text)
        else:
            source_lanes.append(lane_text)
        meta_lanes.append({
            "lane": lane, "platform": platform, "blocked_count": count,
            "free_gb": int(doc.get("free_gb") or 0), "floor_gb": int(doc.get("floor_gb") or 0),
            "deficit_gb": deficit, "age_hours": age_h, "builds": builds,
            "reasons": reasons, "marker": doc.get("_path", ""),
            "timestamp_source": ts_source,
            "producer_stamped": ts_source == "generated_unix",
        })

    if not resource_lanes and not source_lanes:
        detail = "%d variant external source/materialization wait(s) tracked without host degradation: %s" % (
            len(external_source_lanes), " | ".join(external_source_lanes))
        return ("OK", "variant-stage-blocked", detail, "", {"lanes": meta_lanes})

    if resource_lanes and (source_lanes or external_source_lanes):
        detail = "%d variant staging/source lane(s) blocked: resource-floor=%d source=%d: %s" % (
            len(blocked), len(resource_lanes), len(source_lanes), " | ".join(lanes))
    elif resource_lanes:
        detail = "%d variant staging lane(s) refused stage on host resource floor: %s" % (
            len(blocked), " | ".join(resource_lanes))
    else:
        detail = "%d variant source/materialization lane(s) blocked without a host resource floor: %s" % (
            len(blocked), " | ".join(source_lanes))

    actions = []
    if resource_lanes:
        actions.append(
            "Free disk on /System/Volumes/Data is below a stage floor (short %dGB worst lane); "
            "run './bin/appleworm-mem disk prune' and 'python3 scripts/variant-cache-maintenance.py', "
            "or lower the lane floor deliberately via APPLEWORM_MACOS_STAGE_MIN_FREE_GB / "
            "APPLEWORM_MOBILE_STAGE_MIN_FREE_GB." % worst_deficit
        )
    if source_lanes:
        actions.append(
            "Resolve the typed source/materialization blocker named in each marker; do not treat "
            "catalog-miss/package/extract failures as disk pressure."
        )
    if unproduced_lanes:
        actions.append(
            "Marker(s) for %s lack producer generated_unix (not written by the stager; the Go "
            "loader ignores them): rerun the marker's resolver to regenerate a typed marker "
            "instead of hand-writing one." % ",".join(sorted(set(unproduced_lanes)))
        )
    level = "CRIT" if oldest_age_h >= 24 else "WARN"
    return level, "variant-stage-blocked", detail, " ".join(actions), {"lanes": meta_lanes}

TART_VICTIM_DEMAND_STATE_REL = os.path.join("data", "tart_victim_demand_state.json")
TART_VICTIM_DEMAND_BLOCKED_WARN_SEC = 24 * 3600
TART_VICTIM_DEMAND_STALE_SEC = 6 * 3600


def tart_victim_demand_blocked(now_ts=None):
    """Typed demand for absent exact-build victim bases that nothing is building.

    Keys off the consumer's own state file (scripts/tart-victim-demand-builder.py), never log
    text: operator-gated builds (durable stage blocker), demand blocked >24h by a gate, or a
    consumer that stopped running while demand is open. Returns (status, name, detail, hint).
    """
    key = "tart-victim-demand-builder"
    path = os.path.join(ROOT, TART_VICTIM_DEMAND_STATE_REL)
    try:
        with open(path, encoding="utf-8") as fh:
            state = json.load(fh)
    except FileNotFoundError:
        return ("SKIP", key, "demand builder has never run (opt-in marker data/TART_VICTIM_DEMAND_BUILDER_ENABLED)", "")
    except (OSError, ValueError) as exc:
        return ("WARN", key, "demand builder state unreadable: %s" % exc, "inspect %s" % TART_VICTIM_DEMAND_STATE_REL)
    now_ts = now_ts if now_ts is not None else time.time()
    demand = state.get("demand") or {}
    gated = {b: e for b, e in (state.get("builds") or {}).items() if e.get("state") == "operator_gated"}
    problems, hints = [], []
    if gated:
        problems.append("%d build(s) operator-gated: %s" % (
            len(gated), ", ".join("%s(%s)" % (b, e.get("blocker_class", "?")) for b, e in sorted(gated.items()))))
        for b, e in sorted(gated.items()):
            hints.append("%s: %s; then 'python3 scripts/tart-victim-demand-builder.py --reset %s'" % (
                b, e.get("next_action") or "read logs/tart-cve-victim-stage.log", b))
    since = demand.get("blocked_since_unix")
    open_n = int(demand.get("open") or 0)
    if since and open_n > 0 and now_ts - float(since) > TART_VICTIM_DEMAND_BLOCKED_WARN_SEC:
        problems.append("%d demanded build(s) unbuilt for %.0fh, last skip reason=%s" % (
            open_n, (now_ts - float(since)) / 3600.0, demand.get("last_skip_reason") or "?"))
        hints.append("resolve the gate named by last_skip_reason (disk floor, VM slots, locks); the builder never evicts")
    last = float(demand.get("last_invocation_unix") or 0)
    if open_n > 0 and last and now_ts - last > TART_VICTIM_DEMAND_STALE_SEC:
        problems.append("builder last ran %.0fh ago with %d demanded build(s)" % ((now_ts - last) / 3600.0, open_n))
        hints.append("check data/TART_VICTIM_DEMAND_BUILDER_ENABLED and the tart-vm-health-watchdog job")
    if problems:
        return ("WARN", key, "; ".join(problems), " | ".join(hints))
    return ("OK", key, "%d demanded victim build(s) open, none blocked" % open_n, "")


def variant_demand_missing_builds(timeout=60):
    """Typed CVE variant demand stays visible until required builds are staged."""
    key = "variant-demand-missing-builds"

    def result(level, detail, action="", meta=None):
        return level, key, detail, action, dict(meta or {})

    def probe_meta(status, failure_class="", action=""):
        meta = {
            "resource_delta_kind": key,
            "resource_delta_status": status,
        }
        if failure_class:
            meta["failure_class"] = failure_class
        if action:
            meta["next_action"] = action
        return meta

    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return result("OK", "appleworm-mem binary missing; variant demand not inspected in checkout")
    try:
        proc = subprocess.run(
            [mem, "apple-cves", "variant-demand", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            action = "Fix apple-cves variant-demand command before trusting variant staging coverage"
            return result(
                "WARN",
                "variant-demand failed: %s" % ((proc.stderr or proc.stdout or "").strip()[:240] or "unknown error"),
                action,
                probe_meta("probe-failed", "variant-demand-command-failed", action),
            )
        data = json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        action = "Re-run apple-cves variant-demand with a bounded timeout and inspect command/runtime latency"
        return result(
            "WARN",
            "variant-demand timed out after %ss" % timeout,
            action,
            probe_meta("probe-timeout", "variant-demand-timeout", action),
        )
    except Exception as e:
        action = "Repair apple-cves variant-demand JSON/probe failure"
        return result(
            "WARN",
            "variant-demand unavailable: %s" % e,
            action,
            probe_meta("probe-failed", "variant-demand-unavailable", action),
        )

    missing = data.get("missing_builds") or []
    if not missing:
        return result("OK", "all demanded N-1/N variant builds are staged")

    # A build whose every lead row is already typed as environmental/post-diff is not
    # a staging deficit; diff is blocked on attribution, hardware, or an unobtainable
    # catalog entry. Drop those rows so the audit reports only material staging work.
    missing = _filter_variant_demand_environmental_blockers(missing)
    if not missing:
        return result("OK", "all unstaged variant demand is environmental/post-diff; staging queue clear")

    missing = _filter_variant_demand_external_source_markers(missing)
    if not missing:
        return result("OK", "all unstaged variant demand has typed external source blockers; staging queue clear")

    full_installer_missing = [
        row for row in missing
        if isinstance(row, dict) and (row.get("source_kind") or "") == "full-installer"
    ]
    restore_missing = [
        row for row in missing
        if isinstance(row, dict) and (row.get("source_kind") or "") != "full-installer"
    ]
    build_row_dependencies = sum(
        int(row.get("rows") or 0) for row in missing if isinstance(row, dict)
    )
    unique_lead_keys = set()
    unkeyed_rows = 0
    for row in missing:
        if not isinstance(row, dict):
            continue
        row_lead_keys = {
            str(lead or "").strip() for lead in (row.get("lead_keys") or [])
            if str(lead or "").strip()
        }
        if row_lead_keys:
            unique_lead_keys.update(row_lead_keys)
        else:
            # Legacy producers did not emit lead_keys. Preserve their declared
            # row count rather than under-reporting demand we cannot deduplicate.
            unkeyed_rows += int(row.get("rows") or 0)
    total_rows = len(unique_lead_keys) + unkeyed_rows
    max_priority = max([int(row.get("max_priority") or 0) for row in missing if isinstance(row, dict)] or [0])
    samples = []
    top_missing_builds = []
    for row in missing[:5]:
        if not isinstance(row, dict):
            continue
        source = row.get("source_kind") or "ipsw"
        samples.append("%s/%s rows=%s p=%s source=%s" % (
            row.get("version") or "?",
            row.get("build") or "?",
            row.get("rows") or 0,
            row.get("max_priority") or 0,
            source,
        ))
    for row in missing[:12]:
        if not isinstance(row, dict):
            continue
        top_missing_builds.append({
            "platform": row.get("platform") or "",
            "version": row.get("version") or "",
            "build": row.get("build") or "",
            "rows": int(row.get("rows") or 0),
            "max_priority": int(row.get("max_priority") or 0),
            "source_kind": row.get("source_kind") or "ipsw",
            "missing_inputs": list(row.get("missing_inputs") or [])[:6],
            "lead_keys": list(row.get("lead_keys") or [])[:12],
        })
    detail = "variant demand missing %d staged build(s), blocking %d unique CVE row(s) across %d build-row dependencies, max_priority=%d, restore_ipsw=%d full_installer=%d: %s" % (
        len(missing), total_rows, build_row_dependencies, max_priority, len(restore_missing), len(full_installer_missing), ", ".join(samples) or "unnamed")
    if restore_missing:
        action = "Queue/stage demanded restore-IPSW builds: ./bin/appleworm-mem apple-cves variant-demand -json && bash scripts/variant-autostage.sh --force"
    else:
        action = "Queue/materialize demanded full-installer-only builds: ./bin/appleworm-mem variant-full-installer-stage --platform macos; do not mark producer-absent"
    action += "; feasible staging prerequisites actionable queue work, not deploy blockers"
    meta = {
        "resource_delta_kind": key,
        "resource_delta_status": "staging-required",
        "missing_build_count": len(missing),
        "blocked_cve_rows": total_rows,
        "build_row_dependencies": build_row_dependencies,
        "max_priority": max_priority,
        "restore_ipsw_count": len(restore_missing),
        "full_installer_count": len(full_installer_missing),
        "top_missing_builds": top_missing_builds,
        "next_action": action,
    }
    active, active_detail = _variant_autostage_active_context()
    if active:
        meta["resource_delta_status"] = "staging-in-progress"
        meta["active_context"] = active_detail
        return result("OK", "%s; %s" % (detail, active_detail), "", meta)
    return result("WARN", detail, action, meta)


def _filter_variant_demand_environmental_blockers(missing):
    """Drop missing builds where every lead row is blocked on a non-staging reason.

    Staging demand must reflect only rows that would consume a staged build.
    catalog-miss, upstream-embargoed, and post-diff blockers (hardware-absent,
    device-absent, consumer-absent, prerequisite-missing) describe a diff that is
    blocked on attribution, hardware, or an unobtainable catalog entry -- not on
    a missing staged build. Counting them makes builds look permanently missing.
    """
    db_path = os.path.join(ROOT, "data", "intel", "cve.db")
    if not os.path.exists(db_path):
        return missing
    all_lead_keys = []
    for row in missing:
        if not isinstance(row, dict):
            continue
        for lead in row.get("lead_keys") or []:
            all_lead_keys.append(lead)
    if not all_lead_keys:
        return missing
    environmental_post_diff = set()
    try:
        conn = sqlite3.connect(db_path)
        cur = conn.cursor()
        placeholders = ",".join("?" * len(all_lead_keys))
        cur.execute(
            "SELECT lead_key FROM apple_cve_matrix WHERE lead_key IN (%s) AND status='deferred' AND status_substatus='blocked' AND diff_blocker_code IN ('catalog-miss','upstream-embargoed','hardware-absent','device-absent','consumer-absent','prerequisite-missing')"
            % placeholders,
            all_lead_keys,
        )
        for (lead_key,) in cur.fetchall():
            environmental_post_diff.add(lead_key)
        conn.close()
    except Exception:
        return missing
    out = []
    for row in missing:
        if not isinstance(row, dict):
            out.append(row)
            continue
        leads = row.get("lead_keys") or []
        if leads and all(lead in environmental_post_diff for lead in leads):
            continue
        out.append(row)
    return out


def _filter_variant_demand_external_source_markers(missing):
    external_builds = set()
    work = os.path.join(ROOT, "work")
    import glob as _glob
    for path in sorted(_glob.glob(os.path.join(work, VARIANT_STAGE_BLOCKED_GLOB))):
        try:
            with open(path) as fh:
                doc = json.load(fh)
        except Exception:
            continue
        if int(doc.get("blocked_count") or 0) <= 0:
            continue
        reasons = _variant_stage_marker_reasons(doc)
        if not reasons or not all(reason in VARIANT_STAGE_EXTERNAL_SOURCE_REASONS for reason in reasons):
            continue
        for item in doc.get("blocked_builds") or []:
            if not isinstance(item, dict):
                continue
            if doc.get("lane") == "variant-full-installer-stage":
                observed_unix = int(item.get("observed_unix") or doc.get("generated_unix") or 0)
                age_sec = int(time.time()) - observed_unix
                if observed_unix <= 0 or age_sec < -60 or age_sec > 6 * 3600:
                    continue
            build = str(item.get("build") or "").strip()
            if build:
                external_builds.add(build)
    if not external_builds:
        return missing
    out = []
    for row in missing:
        if isinstance(row, dict) and str(row.get("build") or "").strip() in external_builds:
            continue
        out.append(row)
    return out


def _advisory_freshness_offline(reason):
    """Network-independent fallback: how old is the newest advisory we DO have?

    An index fetch can fail for reasons that are not a pipeline defect (offline host,
    Apple rate-limit). Degrading straight to SKIP would let a genuinely dead sync hide
    behind a flaky network, so fall back to a store-only staleness bound.
    """
    db = os.path.join(ROOT, "data", "intel", "cve.db")
    if not os.path.exists(db):
        return "WARN", "apple-advisory-freshness", "%s; and no advisory store at %s" % (reason, db), \
            "Advisory ingest cannot be verified. Run './bin/appleworm-mem apple-cves sync -product all -since-days %d'." % ADVISORY_FRESHNESS_WINDOW_DAYS
    try:
        import sqlite3
        con = sqlite3.connect("file:%s?mode=ro" % db, uri=True)
        try:
            dates = [r[0] for r in con.execute("SELECT release_date FROM apple_advisories")]
        finally:
            con.close()
    except Exception as e:
        return "WARN", "apple-advisory-freshness", "%s; advisory store unreadable: %s" % (reason, e), ""
    newest = None
    for raw in dates:
        for fmt in ("%d %b %Y", "%b %d, %Y", "%B %d, %Y"):
            try:
                parsed = time.strptime((raw or "").strip(), fmt)
                if newest is None or parsed > newest:
                    newest = parsed
                break
            except Exception:
                continue
    if newest is None:
        return "WARN", "apple-advisory-freshness", "%s; advisory store holds no parseable release date (rows=%d)" % (reason, len(dates)), \
            "Run './bin/appleworm-mem apple-cves sync -product all -since-days %d'." % ADVISORY_FRESHNESS_WINDOW_DAYS
    age_days = (time.time() - time.mktime(newest)) / 86400.0
    stamp = time.strftime("%d %b %Y", newest)
    if age_days > ADVISORY_FRESHNESS_OFFLINE_MAX_AGE_DAYS:
        return ("WARN", "apple-advisory-freshness",
                "%s; newest ingested advisory is %s (%.0fd old, offline bound %.0fd)" % (
                    reason, stamp, age_days, ADVISORY_FRESHNESS_OFFLINE_MAX_AGE_DAYS),
                "Advisory ingest may be dead and the index is unreachable. Retry "
                "'./bin/appleworm-mem apple-cves index-lag -product all -json' from a connected host.")
    return ("SKIP", "apple-advisory-freshness",
            "%s; newest ingested advisory %s is %.0fd old (within offline bound %.0fd)" % (
                reason, stamp, age_days, ADVISORY_FRESHNESS_OFFLINE_MAX_AGE_DAYS), "")


def apple_cve_miss_review_health(timeout=30):
    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return "OK", "apple-cve-miss-review", "appleworm-mem binary missing; Apple CVE miss-review lifecycle not inspected in this checkout"
    try:
        proc = subprocess.run(
            [mem, "apple-cves", "summary", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return "WARN", "apple-cve-miss-review", "apple-cves summary failed: %s" % ((proc.stderr or proc.stdout or "").strip()[:240] or "unknown error")
        data = json.loads(proc.stdout or "{}")
    except subprocess.TimeoutExpired:
        return "WARN", "apple-cve-miss-review", "apple-cves summary timed out after %ss" % timeout
    except Exception as e:
        return "WARN", "apple-cve-miss-review", "apple-cves summary unavailable: %s" % e
    rows = int(data.get("rows") or 0)
    statuses = data.get("miss_review_statuses") or {}
    required = int(statuses.get("required") or 0)
    in_progress = int(statuses.get("in-progress") or 0)
    if rows <= 0:
        return "OK", "apple-cve-miss-review", "Apple CVE matrix empty in this checkout; runtime M2 state remains authoritative"
    if required > 0:
        try:
            queue = subprocess.run(
                [mem, "apple-cves", "miss-reviews", "-status", "required", "-grouped", "-n", "5", "-json"],
                cwd=ROOT,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if queue.returncode != 0:
                return "WARN", "apple-cve-miss-review", "Apple CVE miss-review backlog required=%d in-progress=%d rows=%d but worklist probe failed: %s" % (required, in_progress, rows, ((queue.stderr or queue.stdout or "").strip()[:240] or "unknown error"))
            items = json.loads(queue.stdout or "[]")
            visible_groups = sum(1 for item in items if isinstance(item, dict) and item.get("group_key"))
            visible_rows = sum(int(item.get("rows") or 0) for item in items if isinstance(item, dict))
            if visible_groups > 0:
                return "WARN", "apple-cve-miss-review", "Apple CVE miss-review debt unresolved: required=%d in-progress=%d rows=%d visible_groups=%d visible_rows=%d; close groups with typed root-cause, APPLEWORM change, and evidence via apple-cves mark-miss-review -group-key, not just queue visibility" % (required, in_progress, rows, visible_groups, visible_rows)
            return "WARN", "apple-cve-miss-review", "Apple CVE miss-review backlog required=%d in-progress=%d rows=%d but no required groups are visible in apple-cves miss-reviews -grouped" % (required, in_progress, rows)
        except subprocess.TimeoutExpired:
            return "WARN", "apple-cve-miss-review", "Apple CVE miss-review backlog required=%d in-progress=%d rows=%d but worklist probe timed out after %ss" % (required, in_progress, rows, timeout)
        except Exception as e:
            return "WARN", "apple-cve-miss-review", "Apple CVE miss-review backlog required=%d in-progress=%d rows=%d but worklist probe failed: %s" % (required, in_progress, rows, e)
    if in_progress > 0:
        return "OK", "apple-cve-miss-review", "Apple CVE miss-review has %d in-progress row(s) and no required backlog; queue work is tracked separately" % in_progress
    return "OK", "apple-cve-miss-review", "Apple CVE miss-review lifecycle closed for %d row(s)" % rows


REWARD_LOOP_STALE_DAYS = int(env_float("APPLEWORM_REWARD_LOOP_STALE_DAYS", 14))


def reward_loop_open_findings():
    """The realized-payout reward loop is the system's ONLY ground-truth objective
    (operator goal 2026-11-11: maximize Apple-validated payouts, self-improve
    autonomously). It closes only when real Apple portal dispositions flow into the
    verdict ledger via `appleworm-mem verdict ingest-portal`, which reads
    data/submitted_surfaces_portal_*.json. If the ledger is stale AND no portal
    snapshot exists, the loop is OPEN: VerdictRealizedFactor is frozen, so the fleet
    optimizes blind proxies (cycles / artifacts / coverage / Gate-0 count) instead of
    dollars -- the root reason it grinds breadth and never self-corrects toward
    payouts. Make the open loop LOUD so it cannot rot silently. There was NO such
    check before, so a dead reward signal read perfectly healthy for weeks.
    Returns (level, key, detail, action)."""
    import glob as _glob
    ledger = os.path.join(LEARN, "apple_verdicts.jsonl")
    snapshots = _glob.glob(os.path.join(ROOT, "data", "submitted_surfaces_portal_*.json"))
    if not os.path.exists(ledger):
        return ("WARN", "reward-loop-open",
                "no verdict ledger (data/learning/apple_verdicts.jsonl); the realized-payout objective has no ground truth",
                "produce data/submitted_surfaces_portal_*.json from the Apple portal, then `appleworm-mem verdict ingest-portal`")
    age_days = (now() - os.path.getmtime(ledger)) / 86400.0
    pending = 0
    try:
        with open(ledger) as fh:
            for line in fh:
                if '"pending"' in line:
                    pending += 1
    except OSError:
        pass
    if age_days <= REWARD_LOOP_STALE_DAYS and snapshots:
        return ("OK", "reward-loop-open",
                "realized-payout signal live: verdict ledger fresh (%.0fd), %d portal snapshot(s)" % (age_days, len(snapshots)),
                "")
    if not snapshots:
        return ("CRIT", "reward-loop-open",
                "REWARD LOOP OPEN: verdict ledger stale %.0fd, NO portal snapshot (data/submitted_surfaces_portal_*.json) to ingest, %d submission(s) stuck pending. The realized-payout objective is blind, so the fleet optimizes proxies (cycles/artifacts/coverage), not dollars Apple paid." % (age_days, pending),
                "close the reward loop: export Apple-portal dispositions to data/submitted_surfaces_portal_<date>.json; the overseer runs `appleworm-mem verdict ingest-portal` automatically once the snapshot exists")
    ledger_mtime = os.path.getmtime(ledger)
    newer = [sp for sp in snapshots if _portal_snapshot_export_ts(sp, ledger_mtime) > ledger_mtime]
    if newer:
        return ("WARN", "reward-loop-open",
                "verdict ledger stale %.0fd and %d portal snapshot(s) are newer than it (%s); ingestion may be failing" % (
                    age_days, len(newer), ", ".join(sorted(os.path.basename(x) for x in newer))),
                "check `appleworm-mem verdict ingest-portal -dry-run`")
    newest = max(snapshots, key=lambda sp: _portal_snapshot_export_ts(sp, ledger_mtime))
    return ("WARN", "reward-loop-open",
            "verdict ledger stale %.0fd; all %d portal snapshot(s) already ingested (newest export %s) -- the loop needs a FRESH Apple-portal export, not an ingestion fix; %d submission(s) pending" % (
                age_days, len(snapshots), os.path.basename(newest), pending),
            "operator: export current Apple-portal dispositions to data/submitted_surfaces_portal_<YYYY_MM_DD>.json; the overseer ingests it automatically")


def _portal_snapshot_export_ts(path, ledger_mtime):
    """Export time of a portal snapshot: the YYYY_MM_DD in its filename (file mtimes are rewritten by checkouts),
    falling back to mtime when the name carries no date or the date is the ledger's own day (order within a day)."""
    import datetime as _dt
    m = re.search(r"submitted_surfaces_portal_(\d{4})_(\d{2})_(\d{2})", os.path.basename(path))
    try:
        mtime = os.path.getmtime(path)
    except OSError:
        mtime = 0.0
    if not m:
        return mtime
    try:
        day = _dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=_dt.timezone.utc)
    except ValueError:
        return mtime
    if day.date() == _dt.datetime.fromtimestamp(ledger_mtime, _dt.timezone.utc).date():
        return mtime
    return day.timestamp()


def apple_cve_prescribed_fix_rot_findings(timeout=30):
    """Return (level, key, detail, action) for completed miss reviews whose
    prescribed durable ledger edit is missing. Empty detail means healthy."""
    if not os.path.exists(APPLEWORM_MEM):
        return "OK", "apple-cve-prescribed-fix", "appleworm-mem binary missing; prescribed-fix rot check skipped", ""
    try:
        proc = subprocess.run(
            [APPLEWORM_MEM, "apple-cves", "matrix", "-miss-review-status", "complete", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if proc.returncode != 0:
            return "WARN", "apple-cve-prescribed-fix", "apple-cves matrix failed: %s" % ((proc.stderr or proc.stdout or "").strip()[:240] or "unknown error"), ""
        rows = json.loads(proc.stdout or "[]")
    except subprocess.TimeoutExpired:
        return "WARN", "apple-cve-prescribed-fix", "apple-cves matrix timed out after %ss" % timeout, ""
    except Exception as e:
        return "WARN", "apple-cve-prescribed-fix", "apple-cves matrix unavailable: %s" % e, ""
    if not isinstance(rows, list):
        return "WARN", "apple-cve-prescribed-fix", "apple-cves matrix returned non-list: %s" % type(rows).__name__, ""
    rotten = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        fix = row.get("prescribed_durable_fix") or {}
        ledger = (fix.get("ledger_path") or "").strip()
        key = (fix.get("match_key") or "").strip()
        lead = (row.get("lead_key") or "").strip() or (row.get("cve_id") or "").strip()
        if not ledger or not key:
            continue
        path = os.path.join(ROOT, ledger)
        if _ledger_contains_key(path, key):
            continue
        rotten.append((lead, ledger, key))
    if not rotten:
        return "OK", "apple-cve-prescribed-fix", "all %d completed miss-review prescribed ledger key(s) present" % len([r for r in rows if isinstance(r, dict) and (r.get("prescribed_durable_fix") or {}).get("ledger_path")]), ""
    lines = ["%s: %s missing key %r" % (lead, ledger, key) for lead, ledger, key in rotten[:8]]
    suffix = "; ... %d more" % (len(rotten) - 8) if len(rotten) > 8 else ""
    detail = "completed miss review prescribed ledger edits missing: " + "; ".join(lines) + suffix
    action = "Land the prescribed durable edit or reset the miss review to in-progress."
    return "WARN", "apple-cve-prescribed-fix", detail, action


# Set by apple_cve_miss_review_obligation_findings() from the SAME `audit -strict
# -json` payload so the companion dark-producer check reuses one subprocess instead
# of running the audit twice in the hourly gate. Default-open: empty until that
# check runs, which the dark-producer finding treats as "no payload yet".
_LAST_APPLE_CVE_OBLIGATION_PAYLOAD = {}


def apple_cve_dark_producer_finding(data):
    """Flag a DEAD obligation producer: rows exist that need an obligation but
    NOTHING is bound.

    -strict only measures COMPLETED rows, so a producer that derived 0 of N
    parked obligations still read green (the 2026-10-28 CVE-2026-86950 miss: 0
    bound of 4176 parked rows, strict exit 0). Reading the audit's obligation_bound
    counter makes a dark producer visible instead of a false green. Empty matrix
    (local checkout) is OK, not a warn.
    """
    if not isinstance(data, dict):
        return "OK", "apple-cve-miss-review-producer", "apple-cves audit emitted no payload"
    rows = int(data.get("rows") or 0)
    if rows <= 0:
        return "OK", "apple-cve-miss-review-producer", "Apple CVE matrix empty; runtime state authoritative"
    parked = int(data.get("miss_review_required") or 0) + int(data.get("miss_review_in_progress") or 0)
    bound = int(data.get("miss_review_obligation_bound") or 0)
    if parked > 0 and bound == 0:
        return "WARN", "apple-cve-miss-review-producer", (
            "miss-review obligation PRODUCER is dark: %d row(s) need an obligation but bound=0 "
            "(unresolved=%d). Every parked row will sit in-progress/prescribed-fix-pending with no "
            "machine-checkable key. Check the hourly -fix-miss-review actuator ran (state key "
            "miss_review_actuator_ts) and did not time out."
            % (parked, int(data.get("miss_review_obligation_unresolved") or 0))
        )
    return "OK", "apple-cve-miss-review-producer", (
        "%d parked row(s) need an obligation, bound=%d, unresolved=%d"
        % (parked, bound, int(data.get("miss_review_obligation_unresolved") or 0))
    )


def apple_cve_miss_review_obligation_findings(timeout=None):
    """Return (level, key, detail, action) for completed miss reviews that are
    false-green.

    A completed miss review must be bound to a durable, machine-checkable
    obligation: a repository-relative prescribed ledger path whose exact match
    key is present, and a terminal lifecycle state (not needs-diff/unmapped).
    Lifecycle "complete" alone is not closure -- that is the 2026-10-28
    CVE-2026-86950 miss mode, where 2942/2942 rows read complete with empty
    prescribed obligations while the CoreGraphics AA rasterizer cell was never
    served. This runs the audit's own -strict gate so an actuator and this
    check cannot disagree. Empty detail means healthy.
    """
    # The obligation check re-hashes every completed row's prescribed ledger key
    # (~60s on a 3k-row live matrix locally), so it needs a wider window than the
    # cheap summary probes. APPLEWORM_MISS_REVIEW_OBLIGATION_TIMEOUT_SEC overrides.
    if timeout is None:
        timeout = int(env_float("APPLEWORM_MISS_REVIEW_OBLIGATION_TIMEOUT_SEC", 180))
    if not os.path.exists(APPLEWORM_MEM):
        return "OK", "apple-cve-miss-review-obligation", "appleworm-mem binary missing; miss-review obligation check skipped", ""
    try:
        proc = subprocess.run(
            [APPLEWORM_MEM, "apple-cves", "audit", "-strict", "-json"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "WARN", "apple-cve-miss-review-obligation", "apple-cves audit -strict timed out after %ss" % timeout, ""
    except Exception as e:
        return "WARN", "apple-cve-miss-review-obligation", "apple-cves audit -strict unavailable: %s" % e, ""
    # -strict exits 1 exactly when MissReviewObligationUnmet > 0; any other
    # non-zero exit (DB error, unparseable rows) is a separate failure.
    try:
        data = json.loads(proc.stdout or "{}")
    except Exception as e:
        return "WARN", "apple-cve-miss-review-obligation", "apple-cves audit -strict emitted unparseable JSON (exit %d): %s" % (proc.returncode, e), ""
    # Stash the payload so the companion dark-producer check (called from audit()
    # in the SAME interval gate) reuses it rather than spawning a second audit run.
    global _LAST_APPLE_CVE_OBLIGATION_PAYLOAD
    _LAST_APPLE_CVE_OBLIGATION_PAYLOAD = data if isinstance(data, dict) else {}
    if not isinstance(data, dict) or "miss_review_obligation_unmet" not in data:
        return "WARN", "apple-cve-miss-review-obligation", "apple-cves audit emitted no typed miss_review_obligation_unmet field; false-green closure cannot be measured", ""
    unmet = int(data.get("miss_review_obligation_unmet") or 0)
    if unmet <= 0:
        completed = int(data.get("rows") or 0)
        return "OK", "apple-cve-miss-review-obligation", "all completed miss reviews are bound to a current, present obligation (%d row(s) audited)" % completed, ""
    # Only the three false-green kinds -- generic audit kinds (empty-location,
    # miss-review-invalid from an unsupported status) are unrelated to this gate.
    obstacle_kinds = ("obligation-missing", "stale-provenance", "source-change-unbound")
    kinds = {}
    for issue in data.get("issues") or []:
        if not isinstance(issue, dict):
            continue
        kind = str(issue.get("kind") or "").strip()
        if kind in obstacle_kinds:
            kinds[kind] = kinds.get(kind, 0) + 1
    breakdown = ", ".join("%s=%d" % (k, kinds[k]) for k in sorted(kinds)) or "unclassified"
    examples = []
    for issue in (data.get("issues") or []):
        if isinstance(issue, dict) and str(issue.get("kind") or "") in obstacle_kinds:
            examples.append("%s/%s" % (issue.get("lead_key") or issue.get("cve_id") or "?", issue.get("kind")))
        if len(examples) >= 5:
            break
    detail = "completed miss reviews are false-green (lifecycle complete without a current, machine-checkable obligation): unmet=%d [%s]%s" % (
        unmet, breakdown, ("; e.g. " + ", ".join(examples)) if examples else "")
    action = ("A completed miss review must name a repository-relative prescribed ledger path whose exact match key is present, "
              "and must not rest on a nonterminal lifecycle state. Reset false-green rows to in-progress, land the durable "
              "edit, then re-close. Audit with 'appleworm-mem apple-cves audit -strict -json'.")
    return "WARN", "apple-cve-miss-review-obligation", detail, action



def _ledger_contains_key(path, key):
    """Return True if a non-comment line of the ledger contains key."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if line.lstrip().startswith("#"):
                    continue
                if key in line:
                    return True
    except Exception:
        return False
    return False


def doctor_fail_lines(text):
    return [
        ln for ln in (text or "").splitlines()
        if ln.startswith("[FAIL]") or ln.startswith("[CRIT]") or re.search(r"\bdoctor\s+FAIL\b", ln, re.I)
    ]


def doctor_warn_lines(text):
    return [
        ln for ln in (text or "").splitlines()
        if ln.startswith("[WARN]") or re.match(r"^\[SKIP\]\s+doctor lock held\b", ln)
    ]


def self_audit_previous_summary_freshness_line(line):
    return bool(re.match(r"^\[FAIL\]\s+self-audit summary fresh\s+—", str(line or "")))


def filter_self_audit_doctor_probe_failures(rc, fail_lines):
    raw = list(fail_lines or [])
    kept = [ln for ln in raw if not self_audit_previous_summary_freshness_line(ln)]
    if raw and not kept:
        return 0, kept
    return rc, kept


TERMINAL_WALL_HEADING_RE = re.compile(r"^#+.*\bREFUTED\s+\d{4}-\d{2}-\d{2}\b", re.IGNORECASE)
WALL_BULLET_RE = re.compile(r"^\s*-\s")
WALL_RECORD_FIELD_B_RE = re.compile(
    r"(?is)(?:bug\s+classes\s+not\s+attempted|classes[-_\s]not[-_\s]attempted)[\s:=-]+\S")
WALL_RECORD_FIELD_D_RE = re.compile(
    r"(?is)(?:why\s+(?:a\s+different\s+bug\s+class|no\s+other\s+class|another\s+class)"
    r"\s+(?:cannot|can\s*not|can't)\s+live|why[-_\s]no[-_\s]other[-_\s]class)[\s:=-]+\S")


def known_walls_record_findings(root):
    """Return findings for a terminal '... REFUTED <date>' verdict bullet that is
    missing the AGENTS.md 'Required wall record' field (b) classes-not-attempted
    or field (d) why-no-other-class. These two fields are what makes a verdict
    actually dead instead of a build-bounded HOLD; without them the record is
    unaudited prose that nothing else in the loop ever re-checks.

    Scoped to the 'REFUTED <date>' heading shape specifically (not every 'dead' /
    'Hard Wall' heading in skills/*/SKILL.md) because most of those are generic
    PROCEDURE documentation ("## 5. Hard Wall" describing how to write one), not a
    recorded verdict with concrete content to check.
    """
    findings = []
    skills_root = os.path.join(str(root), "skills")
    for dirpath, _, filenames in os.walk(skills_root):
        if "SKILL.md" not in filenames:
            continue
        path = os.path.join(dirpath, "SKILL.md")
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
        except OSError:
            continue
        rel = os.path.relpath(path, str(root))
        heading_line_no = None
        for line_no, line in enumerate(lines, 1):
            if line.startswith("#"):
                if heading_line_no is not None:
                    heading_line_no = None
                if TERMINAL_WALL_HEADING_RE.match(line):
                    heading_line_no = line_no
                continue
            if heading_line_no is None or not WALL_BULLET_RE.match(line):
                continue
            if not (WALL_RECORD_FIELD_B_RE.search(line) and WALL_RECORD_FIELD_D_RE.search(line)):
                findings.append(
                    "%s:%d 'REFUTED' verdict bullet at line %d is missing wall-record field (b) "
                    "bug-classes-not-attempted and field (d) why-no-other-class" % (
                        rel, heading_line_no, line_no))
    return sorted(findings)


def obsolete_skill_command_findings(root):
    """Return skill lines that teach removed appleworm-mem command forms."""
    findings = []
    skills_root = os.path.join(str(root), "skills")
    for dirpath, _, filenames in os.walk(skills_root):
        if "SKILL.md" not in filenames:
            continue
        path = os.path.join(dirpath, "SKILL.md")
        try:
            lines = open(path, encoding="utf-8").read().splitlines()
        except OSError:
            continue
        for line_no, line in enumerate(lines, 1):
            if re.search(r"(?<![A-Za-z0-9_.-])(?:\./bin/)?appleworm-mem\s+add\b", line):
                rel = os.path.relpath(path, str(root))
                findings.append("%s:%d uses removed command 'appleworm-mem add'" % (rel, line_no))
    return sorted(findings)


HARDCODED_SUBMISSION_SOURCE_DIRS = ("cmd", "internal", "runner", "scripts")
HARDCODED_SUBMISSION_ID_RE = re.compile(
    r"(?:submissions/(?:quarantine/|sent/)?[0-9][A-Za-z0-9._-]*|\b(?:178|179)[0-9]{7,}-[A-Za-z0-9._-]+)"
)


def source_line_is_comment(rel_path, line):
    stripped = str(line or "").lstrip()
    if rel_path.endswith((".go", ".js", ".mjs", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".hpp")):
        return stripped.startswith("//") or stripped.startswith("*") or stripped.startswith("/*")
    if rel_path.endswith((".py", ".sh", ".bash", ".zsh", ".yaml", ".yml", ".toml")):
        return stripped.startswith("#")
    return False


def hardcoded_submission_path_findings(root):
    """Return executable control-plane lines that name concrete submission IDs.

    Tests, docs, data ledgers, workspaces, and package contents legitimately contain
    concrete package IDs. Runtime control code should derive package paths from the
    current queue/status ledgers instead of baking in `submissions/<id>` literals.
    Comment-only historical anchors are allowed so postmortems stay searchable.
    """
    findings = []
    root_path = Path(root)
    skipped_dirs = {
        ".git", ".codegraph", "__pycache__", "data", "docs", "memory-snapshot", "node_modules",
        "submissions", "vendor", "work",
    }
    for top in HARDCODED_SUBMISSION_SOURCE_DIRS:
        base = root_path / top
        if not base.exists():
            continue
        for path in base.rglob("*"):
            if not path.is_file():
                continue
            rel = path.relative_to(root_path).as_posix()
            parts = set(path.relative_to(root_path).parts)
            if parts & skipped_dirs:
                continue
            name = path.name
            if name.endswith(".prev"):
                continue
            if name.startswith("test_") or name.endswith(("_test.go", ".test.mjs", ".test.js")):
                continue
            if "/test-" in rel or rel.endswith(".jsonl"):
                continue
            try:
                lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for line_no, line in enumerate(lines, 1):
                if not HARDCODED_SUBMISSION_ID_RE.search(line):
                    continue
                if source_line_is_comment(rel, line):
                    continue
                findings.append("%s:%d hardcodes concrete submission id/path" % (rel, line_no))
    return sorted(findings)


def repo_root_vaddr_file_pollution_findings(root, cap=100):
    findings = []
    try:
        entries = list(Path(root).iterdir())
    except Exception:
        return []
    polluted = []
    for entry in entries:
        try:
            st = entry.lstat()
            if not stat.S_ISREG(st.st_mode):
                continue
            if st.st_size != 0:
                continue
        except OSError:
            continue
        if re.fullmatch(r"0x[0-9A-Fa-f]+", entry.name):
            polluted.append(entry.name)
    if len(polluted) > cap:
        polluted.sort()
        findings.append(
            "%d ignored zero-byte repo-root vaddr file(s) exceed cap %d; examples=%s"
            % (len(polluted), cap, ", ".join(polluted[:5]))
        )
    return findings


def parse_int_literal(raw):
    m = re.search(r"0x[0-9a-fA-F]+|\b\d+\b", str(raw or ""))
    if not m:
        return None
    try:
        return int(m.group(0), 0)
    except ValueError:
        return None


def parser_audit_register(raw):
    m = re.search(r"\b([wx]\d+)\b", str(raw or "").lower())
    return m.group(1) if m else ""


def parse_parser_switch_audit_block(raw_lines):
    block = {"arms": []}
    cur_arm = None
    for raw in raw_lines:
        if not str(raw).strip():
            continue
        line = str(raw).rstrip()
        stripped = line.strip()
        if stripped == "arms:":
            cur_arm = None
            continue
        m = re.match(r"-\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*?)\s*$", stripped)
        if m:
            cur_arm = {m.group(1).replace("-", "_"): m.group(2).strip()}
            block["arms"].append(cur_arm)
            continue
        m = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*?)\s*$", stripped)
        if not m:
            continue
        key = m.group(1).replace("-", "_")
        val = m.group(2).strip()
        if cur_arm is not None and (line.startswith(" ") or line.startswith("\t")):
            cur_arm[key] = val
        else:
            block[key] = val
    return block


def parser_switch_audit_blocks(text):
    blocks = []
    lines = str(text or "").splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() != "PARSER_SWITCH_AUDIT":
            i += 1
            continue
        start_line = i + 1
        raw = []
        i += 1
        while i < len(lines):
            stripped = lines[i].strip()
            if stripped == "```":
                break
            if stripped == "PARSER_SWITCH_AUDIT":
                i -= 1
                break
            raw.append(lines[i])
            i += 1
        block = parse_parser_switch_audit_block(raw)
        block["_line"] = start_line
        blocks.append(block)
        i += 1
    return blocks


def parse_parser_coverage_audit_block(raw_lines):
    block = {"entries": []}
    cur_entry = None
    in_entries = False
    for raw in raw_lines:
        if not str(raw).strip():
            continue
        line = str(raw).rstrip()
        stripped = line.strip()
        if stripped == "entries:":
            in_entries = True
            cur_entry = None
            continue
        m = re.match(r"-\s*([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*?)\s*$", stripped)
        if m and in_entries:
            cur_entry = {m.group(1).replace("-", "_"): m.group(2).strip()}
            block["entries"].append(cur_entry)
            continue
        m = re.match(r"([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*?)\s*$", stripped)
        if not m:
            continue
        key = m.group(1).replace("-", "_")
        val = m.group(2).strip()
        if cur_entry is not None and (line.startswith(" ") or line.startswith("\t")):
            cur_entry[key] = val
        else:
            block[key] = val
    return block


def parser_coverage_audit_blocks(text):
    blocks = []
    lines = str(text or "").splitlines()
    i = 0
    while i < len(lines):
        if lines[i].strip() != "PARSER_COVERAGE_AUDIT":
            i += 1
            continue
        start_line = i + 1
        raw = []
        i += 1
        while i < len(lines):
            stripped = lines[i].strip()
            if stripped == "```":
                break
            if stripped == "PARSER_COVERAGE_AUDIT":
                i -= 1
                break
            raw.append(lines[i])
            i += 1
        block = parse_parser_coverage_audit_block(raw)
        block["_line"] = start_line
        blocks.append(block)
        i += 1
    return blocks


def disasm_lines_for_target(disasm_text, target):
    lines = str(disasm_text or "").splitlines()
    fn = str(target or "").split(":")[-1].strip()
    if not fn:
        return lines
    labels = {fn + ":"}
    if not fn.startswith("_"):
        labels.add("_" + fn + ":")
    start = None
    for idx, line in enumerate(lines):
        if line.strip() in labels:
            start = idx + 1
            break
    if start is None:
        return lines
    end = len(lines)
    for idx in range(start, len(lines)):
        stripped = lines[idx].strip()
        if re.match(r"^[A-Za-z_.$][A-Za-z0-9_.$@<>+-]*:$", stripped):
            end = idx
            break
    return lines[start:end]


def disasm_address(line):
    m = re.match(r"\s*([0-9a-fA-F]+):", str(line or ""))
    return "0x" + m.group(1).lower() if m else "unknown-address"


def fixed_load_size(line):
    low = str(line or "").lower()
    if re.search(r"\bldrb\s+w\d+\s*,\s*\[[^\]]+\]", low):
        return 1
    if re.search(r"\bldrh\s+w\d+\s*,\s*\[[^\]]+\]", low):
        return 2
    m = re.search(r"\bldr\s+([wx])\d+\s*,\s*\[[^\]]+\]", low)
    if m:
        return 8 if m.group(1) == "x" else 4
    return 0


def length_guard_present(lines, length_reg, fixed_size):
    if not length_reg:
        return False
    reg = re.escape(length_reg.lower())
    for line in lines:
        low = str(line or "").lower()
        m = re.search(r"\b(?:cmp|cmn|subs?)\s+%s\s*,\s*#(0x[0-9a-f]+|\d+)\b" % reg, low)
        if m and parse_int_literal(m.group(1)) is not None and parse_int_literal(m.group(1)) >= fixed_size:
            return True
    return False


def disasm_fixed_width_selector_arms(disasm_text, target, selector_reg, length_reg):
    selector_reg = (selector_reg or "").lower()
    length_reg = (length_reg or "").lower()
    if not selector_reg:
        return []
    lines = disasm_lines_for_target(disasm_text, target)
    arms = []
    by_selector = {}
    for idx, line in enumerate(lines):
        low = line.lower()
        m = re.search(r"\bmov\s+(w\d+)\s*,\s*#(0x[0-9a-f]+|\d+)\b", low)
        if not m:
            continue
        tmp_reg = m.group(1)
        selector = parse_int_literal(m.group(2))
        # The miss class here is private/vendor/high-number arms outside the dense common switch.
        if selector is None or selector <= 0xff:
            continue
        cmp_idx = None
        for j in range(idx + 1, min(len(lines), idx + 8)):
            cmp_low = lines[j].lower()
            if re.search(r"\bcmp\s+%s\s*,\s*%s\b" % (re.escape(selector_reg), re.escape(tmp_reg)), cmp_low) or re.search(r"\bcmp\s+%s\s*,\s*%s\b" % (re.escape(tmp_reg), re.escape(selector_reg)), cmp_low):
                cmp_idx = j
                break
        if cmp_idx is None:
            continue
        for k in range(cmp_idx + 1, min(len(lines), cmp_idx + 18)):
            scan_low = lines[k].lower()
            if k > cmp_idx + 1 and re.search(r"\bcmp\s+%s\s*,\s*w\d+\b" % re.escape(selector_reg), scan_low):
                break
            size = fixed_load_size(lines[k])
            if not size:
                continue
            guard = "present" if length_guard_present(lines[cmp_idx + 1:k], length_reg, size) else "missing"
            arm = {
                "selector": selector,
                "fixed_read": size,
                "guard": guard,
                "address": disasm_address(lines[k]),
            }
            prev = by_selector.get(selector)
            if not prev or size > prev["fixed_read"]:
                by_selector[selector] = arm
            break
    for selector in sorted(by_selector):
        arms.append(by_selector[selector])
    return arms


def resolve_repo_path(root, value):
    value = str(value or "").strip()
    if not value or value.upper() == "NONE":
        return ""
    if os.path.isabs(value):
        return value
    return os.path.join(str(root), value)


def parser_audit_completeness_findings(root):
    findings = []
    root = str(root)
    mem_root = os.path.join(root, "memory-snapshot")
    if not os.path.isdir(mem_root):
        return findings
    for dirpath, _, filenames in os.walk(mem_root):
        for filename in sorted(f for f in filenames if f.endswith(".md")):
            path = os.path.join(dirpath, filename)
            rel = os.path.relpath(path, root)
            try:
                text = open(path, encoding="utf-8").read()
            except OSError:
                continue
            for block in parser_switch_audit_blocks(text):
                line = block.get("_line", "?")
                target = block.get("target", "")
                selector_reg = parser_audit_register(block.get("selector_field") or block.get("selector_register"))
                length_reg = parser_audit_register(block.get("length_field") or block.get("length_register"))
                missing_meta = []
                if not target:
                    missing_meta.append("target")
                if not selector_reg:
                    missing_meta.append("selector_field/register")
                if not length_reg:
                    missing_meta.append("length_field/register")
                if missing_meta:
                    findings.append("%s:%s PARSER_SWITCH_AUDIT missing %s" % (rel, line, ", ".join(missing_meta)))
                    continue
                arms = block.get("arms") or []
                arm_by_selector = {}
                for idx, arm in enumerate(arms, 1):
                    missing_arm = [k for k in ("selector", "fixed_read", "guard", "status") if not str(arm.get(k, "")).strip()]
                    if missing_arm:
                        findings.append("%s:%s arm[%d] missing %s" % (rel, line, idx, ", ".join(missing_arm)))
                    selector = parse_int_literal(arm.get("selector"))
                    if selector is not None:
                        arm_by_selector[selector] = arm
                disasm_ref = block.get("disasm", "")
                disasm_path = resolve_repo_path(root, disasm_ref)
                if not disasm_path:
                    continue
                try:
                    disasm_text = open(disasm_path, encoding="utf-8", errors="replace").read()
                except OSError:
                    findings.append("%s:%s disasm not readable: %s" % (rel, line, disasm_ref))
                    continue
                detected = disasm_fixed_width_selector_arms(disasm_text, target, selector_reg, length_reg)
                disasm_rel = os.path.relpath(disasm_path, root) if disasm_path.startswith(root + os.sep) else disasm_path
                for arm in detected:
                    selector = arm["selector"]
                    row = arm_by_selector.get(selector)
                    if row is None:
                        findings.append("%s:%s omits fixed-width selector 0x%x (%d-byte read at %s) from %s" % (
                            rel, line, selector, arm["fixed_read"], arm["address"], disasm_rel))
                        continue
                    guard = str(row.get("guard", "")).strip().lower()
                    status = str(row.get("status", "")).strip().lower()
                    if arm["guard"] == "missing" and guard == "present":
                        findings.append("%s:%s selector 0x%x claims guard=present but %s has no %s length compare before %d-byte read at %s" % (
                            rel, line, selector, disasm_rel, length_reg, arm["fixed_read"], arm["address"]))
                    if arm["guard"] == "missing" and status == "neg":
                        findings.append("%s:%s selector 0x%x has missing fixed-read guard in %s but status=neg" % (
                            rel, line, selector, disasm_rel))
    return sorted(findings)


def parser_coverage_audit_findings(root):
    findings = []
    root = str(root)
    mem_root = os.path.join(root, "memory-snapshot")
    if not os.path.isdir(mem_root):
        return findings
    for dirpath, _, filenames in os.walk(mem_root):
        for filename in sorted(f for f in filenames if f.endswith(".md")):
            path = os.path.join(dirpath, filename)
            rel = os.path.relpath(path, root)
            try:
                text = open(path, encoding="utf-8").read()
            except OSError:
                continue
            for block in parser_coverage_audit_blocks(text):
                line = block.get("_line", "?")
                missing_meta = [k for k in ("target", "source", "status") if not str(block.get(k, "")).strip()]
                if missing_meta:
                    findings.append("%s:%s PARSER_COVERAGE_AUDIT missing %s" % (rel, line, ", ".join(missing_meta)))
                    continue
                entries = block.get("entries") or []
                if not entries:
                    findings.append("%s:%s PARSER_COVERAGE_AUDIT has no entries" % (rel, line))
                    continue
                for idx, entry in enumerate(entries, 1):
                    missing_entry = [k for k in ("name", "trusted_field", "bounds", "status") if not str(entry.get(k, "")).strip()]
                    if missing_entry:
                        findings.append("%s:%s entry[%d] missing %s" % (rel, line, idx, ", ".join(missing_entry)))
    return sorted(findings)


def parser_audit_backlog_health(root):
    root = str(root)
    path = os.path.join(root, "data", "parser_audit_backlog.json")
    try:
        data = json.load(open(path, encoding="utf-8"))
    except FileNotFoundError:
        return "WARN", "parser-audit-backlog", "data/parser_audit_backlog.json missing; parser NEG migration debt is untracked"
    except Exception as e:
        return "WARN", "parser-audit-backlog", "data/parser_audit_backlog.json unreadable: %s" % e
    rows = data.get("rows")
    if not isinstance(rows, list):
        return "WARN", "parser-audit-backlog", "data/parser_audit_backlog.json has no rows array"
    open_rows = []
    malformed = []
    for idx, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            malformed.append("row[%d] is not an object" % idx)
            continue
        missing = [k for k in ("id", "class", "artifact", "status") if not str(row.get(k, "")).strip()]
        if missing:
            malformed.append("row[%d] missing %s" % (idx, ",".join(missing)))
            continue
        artifact = os.path.join(root, str(row.get("artifact")))
        artifact_exists = os.path.exists(artifact)
        if not artifact_exists:
            malformed.append("%s artifact missing: %s" % (row.get("id"), row.get("artifact")))
        status = str(row.get("status")).strip().lower()
        if status == "open":
            if not str(row.get("required_action", "")).strip():
                malformed.append("%s open without required_action" % row.get("id"))
            open_rows.append(row)
        elif str(row.get("class", "")).strip() == "legacy_unstructured_parser_neg":
            if not str(row.get("resolution", "")).strip():
                malformed.append("%s resolved legacy parser row lacks resolution" % row.get("id"))
            if artifact_exists:
                try:
                    artifact_text = open(artifact, encoding="utf-8", errors="replace").read()
                except OSError as e:
                    malformed.append("%s artifact unreadable: %s" % (row.get("id"), e))
                    artifact_text = ""
                if artifact_text and "PARSER_COVERAGE_AUDIT" not in artifact_text and "PARSER_SWITCH_AUDIT" not in artifact_text:
                    malformed.append("%s resolved without structured parser audit block" % row.get("id"))
    inv = data.get("inventory") if isinstance(data.get("inventory"), dict) else {}
    confirmed = int(inv.get("confirmed_same_family_misses", 0) or 0)
    adjacent = int(inv.get("adjacent_recovered_concrete_primitives", 0) or 0)
    open_count = len(open_rows)
    if malformed:
        return "WARN", "parser-audit-backlog", "parser audit backlog malformed: " + "; ".join(malformed[:8])
    if open_rows:
        shown = [
            "%s -> %s" % (row.get("id"), row.get("artifact"))
            for row in open_rows[:6]
        ]
        suffix = "" if open_count <= len(shown) else "; ... %d more" % (open_count - len(shown))
        return (
            "WARN",
            "parser-audit-backlog",
            "legacy parser NEG migration open=%d confirmed_misses=%d adjacent_recovered=%d: %s%s" % (
                open_count, confirmed, adjacent, "; ".join(shown), suffix
            ),
        )
    return (
        "OK",
        "parser-audit-backlog",
        "legacy parser NEG migration closed; confirmed_misses=%d adjacent_recovered=%d rows=%d" % (
            confirmed, adjacent, len(rows)
        ),
    )


def parser_audit_inventory_suffix(root):
    path = os.path.join(str(root), "data", "parser_audit_backlog.json")
    try:
        data = json.load(open(path, encoding="utf-8"))
    except Exception:
        return ""
    inventory = data.get("inventory") if isinstance(data.get("inventory"), dict) else {}
    confirmed = int(inventory.get("confirmed_same_family_misses", 0) or 0)
    adjacent = int(inventory.get("adjacent_recovered_concrete_primitives", 0) or 0)
    if not confirmed and not adjacent:
        return ""
    return "; confirmed_misses=%d adjacent_recovered=%d" % (confirmed, adjacent)


def _registered_parser_coverage_health(
    root, key, label, categories, inventory_dirs, extra_args
):
    """Report registered parser UTI facets lacking exact coverage keys."""
    script = os.path.join(str(root), "scripts", "discover-surfaces.py")
    if not os.path.isfile(script) or not any(os.path.isdir(path) for path in inventory_dirs):
        return "OK", key, "%s inventory unavailable on this host" % label
    try:
        proc = subprocess.run(
            [
                sys.executable,
                script,
                "--root",
                str(root),
                "--show",
                "maybe",
                "--format",
                "tsv",
            ] + list(extra_args),
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return "WARN", key, "coverage probe failed: %s" % exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "unknown error").strip()[:300]
        return "WARN", key, "coverage probe failed: %s" % detail

    rows = []
    reader = csv.DictReader(io.StringIO(proc.stdout or ""), delimiter="\t")
    for row in reader:
        if row.get("category") not in categories:
            continue
        if row.get("status") not in ("unmapped", "maybe-mapped"):
            continue
        rows.append(row)
    inventory = parser_audit_inventory_suffix(root)
    if not rows:
        return "OK", key, "all advertised %s UTI facets have exact coverage keys%s" % (label, inventory)

    bundles = sorted({row.get("bundle_or_label", "unknown") for row in rows})
    examples = [row.get("name", "unknown") for row in rows[:6]]
    return (
        "WARN",
        key,
        "%d uncovered/partial UTI facet(s) across %d %s bundle(s): %s"
        % (len(rows), len(bundles), label, "; ".join(examples)) + inventory,
    )


def registered_parser_application_scan_enabled():
    return os.environ.get("APPLEWORM_SELF_AUDIT_SCAN_APPLICATION_PARSERS", "0").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def spotlight_importer_coverage_health(
    root,
    spotlight_root="/System/Library/Spotlight",
    extension_roots=None,
    installed_application_root="/Applications",
):
    if extension_roots is None:
        extension_roots = [
            "/System/Library/ExtensionKit/Extensions",
            "/System/Applications",
            "/System/Cryptexes/App/System",
            "/System/Library/CoreServices",
            "/System/Library/Frameworks",
            "/System/Library/PrivateFrameworks",
        ]
    extension_roots = list(extension_roots)
    if (
        registered_parser_application_scan_enabled()
        and installed_application_root
        and installed_application_root not in extension_roots
    ):
        extension_roots.append(installed_application_root)
    spotlight_roots = [spotlight_root]
    if (
        registered_parser_application_scan_enabled()
        and installed_application_root
        and installed_application_root not in spotlight_roots
    ):
        spotlight_roots.append(installed_application_root)
    extra_args = []
    for importer_root in spotlight_roots:
        extra_args.extend(["--spotlight-root", importer_root])
    for extension_root in extension_roots:
        extra_args.extend(["--spotlight-extension-root", extension_root])
    return _registered_parser_coverage_health(
        root,
        "spotlight-importer-coverage",
        "Spotlight importer",
        {"mdimporter", "spotlight_extension"},
        spotlight_roots + list(extension_roots),
        extra_args,
    )


def quicklook_handler_coverage_health(
    root,
    quicklook_root="/System/Library/QuickLook",
    extension_roots=None,
    installed_application_root="/Applications",
):
    if extension_roots is None:
        extension_roots = [
            "/System/Library/ExtensionKit/Extensions",
            "/System/Applications",
            "/System/Cryptexes/App/System",
            "/System/Library/CoreServices",
            "/System/Library/Frameworks",
            "/System/Library/PrivateFrameworks",
        ]
    extension_roots = list(extension_roots)
    if (
        registered_parser_application_scan_enabled()
        and installed_application_root
        and installed_application_root not in extension_roots
    ):
        extension_roots.append(installed_application_root)
    extra_args = ["--quicklook-root", quicklook_root]
    for extension_root in extension_roots:
        extra_args.extend(["--quicklook-extension-root", extension_root])
    return _registered_parser_coverage_health(
        root,
        "quicklook-handler-coverage",
        "Quick Look handler",
        {"qlgenerator", "quicklook_extension"},
        [quicklook_root] + list(extension_roots),
        extra_args,
    )


def verification_target():
    """Resolve the macOS version/build that Tart bases must match.

    The lab-resources pin wins when set, otherwise the live host. Without this, a host
    staged onto a developer beta for variant diffing makes every pinned-target blocker
    look like it belongs to a different machine, and the blocker silently disappears
    from doctor output.
    """
    mem = os.path.join(ROOT, "bin", "appleworm-mem")
    cfg = os.path.join(ROOT, "config", "lab-resources.yaml")
    if os.path.exists(mem) and os.path.exists(cfg):
        out = sh("%s lab-resources -config %s -verification-target 2>/dev/null" % (
            shell_quote(mem), shell_quote(cfg))).strip()
        parts = out.split()
        if len(parts) >= 2:
            return parts[0], parts[1]
    return (
        sh("sw_vers -productVersion 2>/dev/null").strip(),
        sh("sw_vers -buildVersion 2>/dev/null").strip(),
    )


def tart_refresh_blocker_context():
    path = os.path.join(ROOT, "work", "tart-base-refresh.blocker.json")
    try:
        data = json.load(open(path))
    except Exception:
        return ""
    if not isinstance(data, dict) or not data.get("class"):
        return ""
    host_version, host_build = verification_target()
    if data.get("host_version") and host_version and data.get("host_version") != host_version:
        return ""
    if data.get("host_build") and host_build and data.get("host_build") != host_build:
        return ""
    reason = str(data.get("reason") or "").strip()
    next_action = str(data.get("next_action") or "").strip()
    return "routed blocker=%s%s%s" % (
        data.get("class"),
        (": " + reason[:220]) if reason else "",
        ("; next=" + next_action[:220]) if next_action else "",
    )


def augment_doctor_health_lines(health_lines):
    blocker = tart_refresh_blocker_context()
    if not blocker:
        return health_lines
    out = []
    for ln in health_lines:
        if "Tart VM health" in ln and "routed blocker=" not in ln:
            out.append(ln + " | " + blocker)
        else:
            out.append(ln)
    return out


def augment_doctor_warn_lines(warn_lines):
    return augment_doctor_health_lines(warn_lines)


def doctor_output_healthy(text):
    text = text or ""
    if doctor_fail_lines(text) or doctor_warn_lines(text):
        return False
    return bool(re.search(r"doctor:\s+healthy", text, re.I) or re.search(r"^\[PASS\]", text, re.M))


DOCTOR_PROBE_TIMEOUT_RC = 124

# cmd/appleworm-mem/main.go cmdDoctor prints this marker and exits 0 BEFORE running any
# check when a concurrent doctor already holds the flock. Structured marker, not
# free-text: it is emitted by exactly one call site.
DOCTOR_LOCK_SKIP_RE = re.compile(r"^\[SKIP\]\s+doctor lock held\b", re.M)


def doctor_probe_skipped(text):
    """True when appleworm-mem declined to run because another doctor held the lock."""
    return bool(DOCTOR_LOCK_SKIP_RE.search(text or ""))


def doctor_probe_reason(rc, fail_lines, text=""):
    """Name why the probe reached no verdict, or '' when it completed."""
    if not doctor_probe_incomplete(rc, fail_lines, text):
        return ""
    if doctor_probe_skipped(text):
        return "another doctor run held the lock, so no check executed"
    sig = doctor_probe_signal(rc)
    if sig:
        return "was terminated by signal %s before printing any verdict" % sig
    total = re.search(r"TIMEOUT: appleworm-mem doctor exceeded (\d+)s including lock wait", text or "")
    if total:
        return "did not complete within %ss including lock wait" % total.group(1)
    return "did not complete within %ss" % DEFAULT_DOCTOR_TIMEOUT_SECONDS


def doctor_probe_signal(rc):
    """Signal name when subprocess reports a signal-terminated doctor, else ''.

    subprocess.run returns -N when the child died from signal N (SIGKILL from a
    memory/wedge guard or the kernel under host pressure). That is a probe that
    never reached a verdict, the same class as the 124 timeout, not a failed check.
    """
    try:
        rc = int(rc)
    except (TypeError, ValueError):
        return ""
    if rc >= 0:
        return ""
    try:
        return signal.Signals(-rc).name
    except Exception:
        return "%d" % -rc


def doctor_probe_incomplete(rc, fail_lines, text=""):
    """True when the doctor probe never reached a verdict.

    Two distinct channels produce a verdict-free probe, and both are probe
    failures masquerading as target failures:

    * killed  — ``timeout`` reports 124, or subprocess reports a negative rc
      (signal-terminated, e.g. SIGKILL under host pressure), and appleworm-mem
      printed no [FAIL]/[CRIT].
    * skipped — another doctor holds the flock, so cmdDoctor prints the [SKIP]
      marker and exits 0 having run zero checks. rc=0 here means "did not run",
      NOT "healthy", so a caller that reads it as a completed verdict lets an
      unrelated concurrent run decide this host's health.

    Either way no check was observed, so callers must treat the result as
    unknown rather than as a failing or passing target.
    """
    if list(fail_lines or []):
        return False
    if doctor_probe_skipped(text):
        return True
    try:
        rc = int(rc)
    except (TypeError, ValueError):
        return False
    return rc == DOCTOR_PROBE_TIMEOUT_RC or rc < 0


def live_doctor_healthy():
    rc, out = run_appleworm_doctor()
    if doctor_probe_incomplete(rc, doctor_fail_lines(out), out):
        return PROBE_INCOMPLETE
    return rc == 0 and doctor_output_healthy(out)


def adhoc_app_sandbox_producer_launches(timeout=60):
    """True iff LaunchServices currently executes an ad-hoc App-Sandbox producer on this
    host (the feedback-loop-optimizer admission oracle). None when the probe cannot run."""
    if not os.path.exists(APPLEWORM_MEM):
        return None
    try:
        proc = subprocess.run(
            [APPLEWORM_MEM, "admission-scan", "-kind", "signing-profile"],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
    except Exception:
        return None
    for line in (proc.stdout or "").splitlines():
        if line.startswith("adhoc_app_sandbox_producer_launch="):
            return line.split("=", 1)[1].strip() == "1"
    return None


def launch_note(launches):
    """Render the bare-metal ad-hoc App-Sandbox producer-launch oracle result
    for an audit message. This is ONLY informative context now -- it is never
    the sole gate on whether the escalate-reprobe actuator runs, since a
    gui-session row is refuted by its own independent measured capability."""
    if launches is None:
        return "producer-launch oracle unavailable"
    return "adhoc_app_sandbox_producer_launch=%d" % (1 if launches else 0)


def resource_reprobe_metric_map(timeout=30):
    """subtype -> measured-capability metric, derived from the Go definition (single
    source of truth). Falls back to RESOURCE_REPROBE_SUBTYPES_FALLBACK, logging the
    fallback, when the binary is missing or the call fails. Cached per process."""
    global _RESOURCE_REPROBE_SUBTYPES_CACHE
    if _RESOURCE_REPROBE_SUBTYPES_CACHE is not None:
        return _RESOURCE_REPROBE_SUBTYPES_CACHE
    derived = None
    reason = "binary missing"
    if os.path.exists(APPLEWORM_MEM):
        try:
            p = subprocess.run([APPLEWORM_MEM, "escalate-reprobe", "-print-subtypes", "-json"],
                               cwd=ROOT, capture_output=True, text=True, timeout=timeout)
            if p.returncode == 0:
                subs = json.loads(p.stdout or "").get("subtypes")
                if isinstance(subs, dict) and subs:
                    derived = {str(k).strip().lower(): str(v) for k, v in subs.items()}
                else:
                    reason = "empty subtype map"
            else:
                reason = "exit %d (binary predates -print-subtypes?)" % p.returncode
        except Exception as e:
            reason = "%s" % e
    if derived is None:
        log("resource_reprobe_subtypes: falling back to static subtype list (%s)" % reason)
        derived = dict(RESOURCE_REPROBE_SUBTYPES_FALLBACK)
    _RESOURCE_REPROBE_SUBTYPES_CACHE = derived
    return derived


def resource_reprobe_subtypes(timeout=30):
    """Reprobe-eligible resource-blocker subtypes (keys of the Go-derived map)."""
    return frozenset(resource_reprobe_metric_map(timeout))


def _escalation_untyped_bucket(sub):
    return sub if sub else "untyped"


def _non_reprobe_rot_summary(non_eligible):
    """Per-subtype count + oldest lead for default-open rot visibility."""
    parts = []
    for sub, rows in sorted(non_eligible.items(), key=lambda kv: -len(kv[1])):
        oldest = min(rows, key=lambda r: r[0])
        parts.append("%s=%d (oldest %dd: %s)" % (sub, len(rows), int((now() - oldest[0]) / 86400), oldest[1] or "?"))
    return ", ".join(parts)


def _run_escalation_resource_rot_audit_reprobe(timeout=60):
    """Surface resource-parked escalations that rot forever.

    filterAutonomousBlockedProducerRows removes pre-target-blocked rows from autonomous
    leasing, and a static-input (producer-absent) park clears ONLY via a lead-scoped delta,
    which needs the lead re-leased -- so a parked lead is never re-run and never self-clears.
    self_audit is 'structurally blind to resource rot' (module docstring); this closes that
    for the App-Sandbox-producer class, where the admission oracle can prove the host
    capability is back.

    Read-only. It NEVER clears a park: producer-absent is per-lead static-input and a blind
    bulk-clear caused the 2026-08-22 ShareKit incident. It only makes the rot visible so the
    overseer can re-probe a bounded batch (per-lead re-lease + honest retest).
    Returns (level, key, detail, action).
    """
    key = "escalation-resource-rot"
    if not os.path.exists(ESCALATIONS_LEDGER):
        return ("SKIP", key, "escalations ledger missing: %s" % ESCALATIONS_LEDGER, "")
    try:
        with open(ESCALATIONS_LEDGER) as fh:
            rows = json.load(fh)
    except Exception as e:
        return ("WARN", key, "escalations ledger unreadable: %s" % e, "")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return ("WARN", key, "escalations ledger has unexpected shape", "")
    cutoff = now() - int(ESCALATION_ROT_DAYS * 86400)
    eligible_subs = resource_reprobe_subtypes()
    buckets = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        if str(r.get("status", "")).strip().lower() != "open":
            continue
        if not r.get("pre_target_blocked"):
            continue
        sub = str(r.get("resource_blocker_subtype") or "").strip().lower()
        last = r.get("last_attempt_unix") or r.get("last_progress_unix") or r.get("opened_unix") or 0
        try:
            last = int(last)
        except (TypeError, ValueError):
            last = 0
        if last and last > cutoff:
            continue
        if sub not in eligible_subs:
            continue  # surfaced by _non_reprobe_rot (default-open), not actuated here
        buckets.setdefault(sub, []).append(r)
    rotting = sum(len(v) for v in buckets.values())
    by_sub = ", ".join("%s=%d" % (k2, len(v)) for k2, v in sorted(buckets.items(), key=lambda kv: -len(kv[1])))
    if rotting < ESCALATION_REPROBE_MIN:
        return ("OK", key, "%d App-Sandbox-producer parked escalation(s) rotting past %dd" % (rotting, int(ESCALATION_ROT_DAYS)), "")
    launches = adhoc_app_sandbox_producer_launches()
    # gui-session rows are refuted by their own measured capability on the Go
    # side, never by this bare-metal oracle, so its result may only short-
    # circuit the actuator call while there are zero gui-session rows to
    # consider -- otherwise a bare-metal host that cannot launch an ad-hoc
    # App-Sandbox producer would permanently hide a real, independently
    # reprobe-eligible gui-session rot (this is exactly how CVE-2026-43652 and
    # 39 other gui-session parks went invisible for 40-70+ days).
    metric_map = resource_reprobe_metric_map()
    # Any bucket gated by a metric OTHER than producer-launch (gui-session, tart-vm, ...)
    # is refuted only by its own capability, which the Go actuator reads itself.
    has_gui_session_rows = any(metric_map.get(sub) != PRODUCER_LAUNCH_METRIC for sub in buckets)
    if launches is None and not has_gui_session_rows:
        return ("WARN", key,
                "%d App-Sandbox-producer parked escalation(s) rotting past %dd (%s); producer-launch oracle unavailable" % (rotting, int(ESCALATION_ROT_DAYS), by_sub),
                "run './bin/appleworm-mem admission-scan -kind signing-profile'; if adhoc_app_sandbox_producer_launch=1, re-probe a bounded batch of the oldest parked escalations")
    if not launches and not has_gui_session_rows:
        return ("OK", key,
                "%d parked escalation(s) past %dd but the ad-hoc App-Sandbox producer does not launch on this host -- correctly parked (%s)" % (rotting, int(ESCALATION_ROT_DAYS), by_sub),
                "")
    rep = run_escalation_reprobe_actuator()
    if rep is not None:
        eligible = int(rep.get("eligible") or 0)
        reprobed = len(rep.get("reprobed") or [])
        excluded = "build-pair=%d out-of-scope=%d young=%d" % (
            int(rep.get("excluded_build_pair") or 0), int(rep.get("excluded_out_of_scope") or 0), int(rep.get("excluded_young") or 0))
        if rep.get("gated_noop"):
            return ("OK", key,
                    "%d parked escalation(s) past %dd; escalate-reprobe capability gate closed (%s=%s) -- correctly parked (%s)" % (
                        rotting, int(ESCALATION_ROT_DAYS), rep.get("capability", ""), rep.get("capability_value", ""), by_sub), "")
        if reprobed > 0:
            return ("OK", key,
                    "%d parked escalation(s) past %dd (%s); escalate-reprobe actuator re-admitted %d of %d resource-parked lead(s) for one honest retest (%s); remaining drain next interval" % (
                        rotting, int(ESCALATION_ROT_DAYS), by_sub, reprobed, eligible, excluded), "")
        if eligible == 0:
            return ("OK", key,
                    "%d parked escalation(s) past %dd (%s) but 0 lead(s) eligible this pass: the rest are not yet refutable by any measured capability (%s; %s)" % (
                        rotting, int(ESCALATION_ROT_DAYS), by_sub, launch_note(launches), excluded), "")
    detail = "%d resource-parked escalation(s) rotting past %dd (%s; %s)" % (rotting, int(ESCALATION_ROT_DAYS), by_sub, launch_note(launches))
    if rep is not None:
        detail += "; escalate-reprobe actuator made no progress (eligible=%d reprobed=0)" % int(rep.get("eligible") or 0)
    action = ("escalation resource rot: %d resource-parked lead(s) stay parked despite a positive measured capability for at least one present subtype (%s). "
              "Re-probe a bounded batch of the oldest (per-lead re-lease + honest retest); do NOT fleet-clear (2026-08-22 ShareKit incident)." % (rotting, by_sub))
    return ("WARN", key, detail, action)


def _non_reprobe_rot(rows, cutoff):
    """Open pre_target_blocked rows past the rot window whose subtype is NOT
    reprobe-eligible (hardware-absent, prerequisite-missing, untyped, ...), keyed by
    subtype ("untyped" for an empty one) -> [(last_unix, lead_key)]. Default-open: a
    subtype is excluded only by being in the Go-derived eligible set."""
    eligible_subs = resource_reprobe_subtypes()
    out = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        if str(r.get("status", "")).strip().lower() != "open" or not r.get("pre_target_blocked"):
            continue
        sub = str(r.get("resource_blocker_subtype") or "").strip().lower()
        if sub in eligible_subs:
            continue
        last = r.get("last_attempt_unix") or r.get("last_progress_unix") or r.get("opened_unix") or 0
        try:
            last = int(last)
        except (TypeError, ValueError):
            last = 0
        if last and last > cutoff:
            continue
        out.setdefault(_escalation_untyped_bucket(sub), []).append((last, str(r.get("lead_key") or "").strip()))
    return out


def run_escalation_resource_rot_audit(timeout=60):
    """Reprobe-eligible rot (actuated, see _run_escalation_resource_rot_audit_reprobe)
    plus default-open visibility of every OTHER open pre_target_blocked row past the rot
    window, by subtype with the oldest lead. Non-eligible rot is never actuated here (no
    measured capability can refute it); it is surfaced so the overseer/operator sees it.
    Returns (level, key, detail, action)."""
    level, key, detail, action = _run_escalation_resource_rot_audit_reprobe(timeout)
    if level == "SKIP":
        return (level, key, detail, action)
    try:
        with open(ESCALATIONS_LEDGER) as fh:
            rows = json.load(fh)
        if isinstance(rows, dict):
            rows = list(rows.values())
        non_eligible = _non_reprobe_rot(rows if isinstance(rows, list) else [],
                                        now() - int(ESCALATION_ROT_DAYS * 86400))
    except Exception:
        return (level, key, detail, action)
    total = sum(len(v) for v in non_eligible.values())
    if not total:
        return (level, key, detail, action)
    summary = "non-reprobe-eligible rot past %dd: %d lead(s): %s" % (
        int(ESCALATION_ROT_DAYS), total, _non_reprobe_rot_summary(non_eligible))
    detail = "%s; %s" % (detail, summary)
    if total >= ESCALATION_ROT_MIN:
        level = "WARN"
        action = ((action + " | ") if action else "") + (
            "%d parked lead(s) have no measured refuting capability and never self-clear (%s); "
            "supply the typed resource delta / hardware / prerequisite, or retype the park." % (total, ", ".join(sorted(non_eligible))))
    return (level, key, detail, action)


def run_escalation_capability_stale_audit(timeout=60):
    """Surface a resource-blocker subtype whose oldest park has gone unresolved far longer
    than the normal rot window -- a signal that the underlying capability may be
    structurally broken, not merely slow to come back.

    run_escalation_resource_rot_audit reports 'correctly parked' identically whether a
    capability has been negative for 1 day or 100: gated_noop is a snapshot of the current
    pass, not a duration. The Go side's own repeated-no-progress wall (leadBudgetBlocks)
    explicitly exempts every pre_target_blocked row from that check by design -- a resource
    wait must not be penalized like a methodology dead end -- so nothing else ever asks
    whether a given wait has gone on long enough to deserve a human look. This is read-only
    and never clears or mutates a park; it only gives the stuck case a distinct, visible
    WARN instead of leaving it indistinguishable from a park that is still healthily young.
    """
    key = "escalation-capability-stale"
    if not os.path.exists(ESCALATIONS_LEDGER):
        return ("SKIP", key, "escalations ledger missing: %s" % ESCALATIONS_LEDGER, "")
    try:
        with open(ESCALATIONS_LEDGER) as fh:
            rows = json.load(fh)
    except Exception as e:
        return ("WARN", key, "escalations ledger unreadable: %s" % e, "")
    if isinstance(rows, dict):
        rows = list(rows.values())
    if not isinstance(rows, list):
        return ("WARN", key, "escalations ledger has unexpected shape", "")

    eligible_subs = resource_reprobe_subtypes()
    oldest_by_sub = {}  # subtype -> (age_unix, lead_key)
    count_by_sub = {}
    for r in rows:
        if not isinstance(r, dict):
            continue
        if str(r.get("status", "")).strip().lower() != "open":
            continue
        if not r.get("pre_target_blocked"):
            continue
        sub = str(r.get("resource_blocker_subtype") or "").strip().lower()
        if sub not in eligible_subs:
            continue
        age_unix = r.get("last_attempt_unix") or r.get("last_progress_unix") or r.get("opened_unix") or 0
        try:
            age_unix = int(age_unix)
        except (TypeError, ValueError):
            age_unix = 0
        if age_unix <= 0:
            continue  # unknown age, not "the beginning of time" -- never the oldest
        count_by_sub[sub] = count_by_sub.get(sub, 0) + 1
        cur = oldest_by_sub.get(sub)
        if cur is None or age_unix < cur[0]:
            oldest_by_sub[sub] = (age_unix, str(r.get("lead_key") or "").strip())

    stale_cutoff = now() - int(ESCALATION_CAPABILITY_STALE_DAYS * 86400)
    stuck = {sub: v for sub, v in oldest_by_sub.items() if v[0] < stale_cutoff}
    if not stuck:
        return ("OK", key, "no resource-blocked subtype stuck past %dd" % int(ESCALATION_CAPABILITY_STALE_DAYS), "")

    # The Go actuator owns typed build-pair and out-of-scope exclusions. A stale
    # subtype alone does not establish a stuck local capability when every old
    # row belongs to one of those namespaces.
    rep = run_escalation_reprobe_actuator(dry_run=True, rot_days=ESCALATION_CAPABILITY_STALE_DAYS)
    if rep is not None and int(rep.get("eligible") or 0) == 0 and int(rep.get("excluded_capability_gated") or 0) == 0:
        return ("OK", key, "no eligible resource-blocked lead stuck past %dd; excluded build-pair=%d out-of-scope=%d" % (
            int(ESCALATION_CAPABILITY_STALE_DAYS), int(rep.get("excluded_build_pair") or 0),
            int(rep.get("excluded_out_of_scope") or 0)), "")

    parts = []
    for sub, (age_unix, lead) in sorted(stuck.items(), key=lambda kv: kv[1][0]):
        age_days = int((now() - age_unix) / 86400)
        parts.append("%s stuck %dd (n=%d, oldest=%s)" % (sub, age_days, count_by_sub[sub], lead or "?"))
    detail = "%d resource-blocker subtype(s) stuck past %dd: %s" % (
        len(stuck), int(ESCALATION_CAPABILITY_STALE_DAYS), "; ".join(parts))
    action = (
        "a resource-blocker subtype has stayed negative past %dd with no successful retest -- "
        "investigate whether the underlying capability is genuinely broken rather than leaving it "
        "parked indefinitely (for gui-session: run a real 'verify-vm -profile gui-victim' attempt "
        "and inspect why the guest Aqua proof fails, per skills/tart-vm-isolation/SKILL.md)." % int(ESCALATION_CAPABILITY_STALE_DAYS)
    )
    return ("WARN", key, detail, action)


def run_escalation_reprobe_actuator(timeout=60, dry_run=False, rot_days=None):
    """Run the bounded per-lead re-probe (appleworm-mem escalate-reprobe) and return its JSON
    summary, or None when the binary is missing or the run fails. The Go side owns every
    gate (measured producer-launch capability, typed subtype, build-pair/out-of-scope
    namespaces, age, alias folding, idempotence stamp); this only actuates and reports."""
    if not os.path.exists(APPLEWORM_MEM):
        return None
    try:
        cmd = [APPLEWORM_MEM, "escalate-reprobe", "-json",
               "-max", str(ESCALATION_REPROBE_MAX),
               "-rot-days", str(ESCALATION_ROT_DAYS if rot_days is None else rot_days)]
        if dry_run:
            cmd.append("-dry-run")
        p = subprocess.run(cmd,
                           cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None
    if p.returncode != 0:
        return None
    try:
        out = json.loads(p.stdout or "")
    except Exception:
        return None
    return out if isinstance(out, dict) else None


def now():
    return int(time.time())


def load_state():
    try:
        return json.load(open(STATE))
    except Exception:
        return {}


def append_hunt_log_go(event_type, payload, projections=()):
    """Append through the Go hunt-log contract and regenerate derived read-models.

    The payload travels in a temp file (--payload-file), never argv. The self-audit
    state (~0.6 MB, mostly alert fingerprints) passed as --payload, doubled by a
    redundant raw_state copy, exceeded macOS ARG_MAX from 2026-12-07: every
    audit/tick append failed with E2BIG and only the legacy fallback file was written.
    """
    fd, path = tempfile.mkstemp(prefix="self-audit-payload-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(payload, fh, separators=(",", ":"))
        cmd = [
            APPLEWORM_MEM,
            "hunt-log",
            "append",
            "--log", HUNT_LOG,
            "--type", event_type,
            "--payload-file", path,
        ]
        if projections:
            cmd.extend(["--project", ",".join(projections)])
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def save_state(s):
    """Persist audit state as an audit/tick event, then project the read-model."""
    try:
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        # The self_audit_state projection returns the whole payload body, so the
        # state is carried once; a nested raw_state copy only doubled every tick.
        payload = dict(s)
        append_hunt_log_go("audit/tick", payload, ["self_audit_state", "agent_status"])
    except Exception as e:
        # Fallback: keep the legacy file intact so existing readers survive.
        try:
            os.makedirs(os.path.dirname(STATE), exist_ok=True)
            json.dump(s, open(STATE, "w"), indent=2)
        except Exception:
            pass
        log("save_state fallback write: %s" % e)


def audit_locked(ingest_logs=False):
    try:
        os.makedirs(os.path.dirname(STATE_LOCK), exist_ok=True)
    except Exception:
        if ingest_logs:
            ingest_feedback_logs()
        audit()
        return True
    with open(STATE_LOCK, "w") as lock:
        deadline = time.monotonic() + SELF_AUDIT_LOCK_TIMEOUT_SEC
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    return False
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
        if ingest_logs:
            ingest_feedback_logs()
        audit()
        return True


def load_codex_child_state():
    try:
        with open(CODEX_CHILD_STATE) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def state_codex_candidates():
    state = load_codex_child_state()
    rows = []
    for key, meta in state.items():
        try:
            pid = int((meta or {}).get("pid", key))
        except Exception:
            continue
        try:
            started = int((meta or {}).get("started", 0))
        except Exception:
            started = 0
        try:
            pgid = int((meta or {}).get("pgid", pid))
        except Exception:
            pgid = pid
        rows.append({
            "pid": pid,
            "ppid": 0,
            "pgid": pgid,
            "age": max(0, now() - started),
            "cmd": str((meta or {}).get("cmd", "")),
            "source": "state",
        })
    return rows


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with open(LOG, "a") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + msg + "\n")
    except Exception:
        pass


def webhook():
    try:
        m = re.search(r'slack_webhook:\s*"(https[^"]+)"', open(CFG).read())
        return m.group(1) if m else ""
    except Exception:
        return ""


def slack(text):
    if not SLACK_ENABLED:
        return False
    url = webhook()
    if not url:
        return False
    try:
        req = urllib.request.Request(url, data=json.dumps({"text": text}).encode(),
                                     headers={"content-type": "application/json"})
        urllib.request.urlopen(req, timeout=SLACK_TIMEOUT_SEC)
        return True
    except Exception:
        return False


PACKAGE_STATUS_JSON_FILE = "PACKAGE_STATUS.json"
PACKAGE_STATUS_ORDER = [
    "submit-ready", "triage-ready", "gated-review", "hold", "sent",
    "duplicate-sent", "suppressed", "duplicate-suppressed", "quarantined",
    "follow-up-evidence", "addendum-ready", "draft", "not-ready",
]


def canonical_package_status(raw):
    s = re.sub(r"[_\s]+", "-", (raw or "").strip().lower())
    aliases = {
        "submit": "submit-ready",
        "submission-ready": "submit-ready",
        "ready-to-submit": "submit-ready",
        "submit-ready-followup": "submit-ready",
        "submit-ready-follow-up": "submit-ready",
        "followup-ready": "submit-ready",
        "follow-up-ready": "submit-ready",
        "review-ready": "triage-ready",
        "gated": "gated-review",
        "blocked": "gated-review",
        "submitted": "sent",
        "apple-submitted": "sent",
        "duplicate-submitted": "duplicate-sent",
        "quarantine": "quarantined",
        "follow-up": "follow-up-evidence",
        "followup": "follow-up-evidence",
        "addendum": "addendum-ready",
    }
    s = aliases.get(s, s)
    return s if s in PACKAGE_STATUS_ORDER else ""


def read_package_status_file(pkg_dir):
    try:
        with open(os.path.join(pkg_dir, PACKAGE_STATUS_JSON_FILE)) as f:
            rec = json.load(f)
        status = canonical_package_status(rec.get("status", ""))
        if status:
            return {
                "status": status,
                "note": str(rec.get("note", "") or ""),
                "blocker_class": str(rec.get("blocker_class", "") or ""),
                "reason": str(rec.get("reason", "") or ""),
                "next_action": str(rec.get("next_action", "") or ""),
                "owner": str(rec.get("owner", "") or ""),
                "owner_reason": str(rec.get("owner_reason", "") or ""),
                "owner_set_by": str(rec.get("owner_set_by", "") or ""),
                "owner_set_unix": rec.get("owner_set_unix", 0),
                "source": PACKAGE_STATUS_JSON_FILE,
            }
    except Exception:
        return None


# Typed category for a held package's blocker, gated on the exact `blocker_class` enum (never
# substring-matching free-text reason/note). Added 2026-10-16: each held package already carries a
# typed blocker_class, but nothing aggregated it, so the long no-SENT shipping stall was opaque and
# the autonomously-actionable subset (a headless SIP-on run, an evidence refresh) was never routed
# apart from the operator/hardware-gated and dead holds. Categories:
#   vm-actionable   — a headless SIP-on/verify-vm run can produce the missing Gate-0 artifact
#   code-actionable — a package/PoC/source fix can clear it without new exploitation
#   exploit-dev     — needs real exploitation work (chain, controlled primitive); not a quick run
#   hardware-gated  — needs a physical device / kernel-debug rig the host lacks
#   operator-gated  — needs an operator action (consent grant, SIP-on GUI seat, portal decision)
#   dead            — no path to a standalone ship without becoming a different bug (NEG/by-design)
SHIPPING_BLOCKER_CLASSES_FILE = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "cmd", "appleworm-mem", "package_blocker_classes.json")


def load_shipping_blocker_categories(path=SHIPPING_BLOCKER_CLASSES_FILE):
    """Single canonical blocker_class vocabulary, shared with the Go package-status producer
    (cmd/appleworm-mem/package_blocker_classes.json, go:embed). A missing/invalid file yields an empty
    map so every hold surfaces as unclassified (loud), never a silently stale inline copy."""
    try:
        with open(path) as fh:
            classes = json.load(fh).get("classes") or {}
        return {str(k).strip().lower(): str(v).strip() for k, v in classes.items()}
    except Exception:
        return {}


SHIPPING_BLOCKER_CATEGORY = load_shipping_blocker_categories()
SHIPPING_BLOCKER_ACTIONABLE = ("vm-actionable", "code-actionable")


def classify_shipping_blocker(info):
    """Typed category for a held package; human ownership needs a typed, attributed reason."""
    bc = (info.get("blocker_class") or "").strip().lower()
    owner = (info.get("owner") or "").strip().lower()
    cat = SHIPPING_BLOCKER_CATEGORY.get(bc, "")
    if not cat:
        # typed suffix families (documented resource classes), still not free-text matching
        if bc.endswith("-hardware-absent"):
            cat = "hardware-gated"
        elif bc.endswith(("-absent", "-unavailable")) or bc in ("companion-absent", "session-absent", "producer-absent"):
            cat = "operator-gated"
        elif not bc:
            cat = "unclassified"
        else:
            cat = "unclassified"
    if owner == "operator" and operator_hold_has_typed_reason(info):
        cat = "operator-gated"
    return cat


OPERATOR_HOLD_REASONS = frozenset(("consent", "gui-seat", "hardware", "credentials", "portal-decision", "operator-claimed"))


def operator_hold_has_typed_reason(info):
    try:
        owner_set_unix = int(info.get("owner_set_unix") or 0)
    except (ValueError, TypeError):
        owner_set_unix = 0
    return ((info.get("owner_reason") or "").strip().lower() in OPERATOR_HOLD_REASONS
            and bool((info.get("owner_set_by") or "").strip())
            and owner_set_unix > 0)


def package_status_context():
    root = os.path.join(ROOT, "submissions")
    counts = {}
    ready = []
    try:
        names = sorted(os.listdir(root))
    except Exception:
        return ""
    for name in names:
        pkg_dir = os.path.join(root, name)
        if not os.path.isdir(pkg_dir) or name == "quarantine":
            continue
        info = read_package_status_file(pkg_dir)
        if not info:
            continue
        status = info["status"]
        counts[status] = counts.get(status, 0) + 1
        if status == "submit-ready":
            suffix = (" — " + info["note"][:120]) if info.get("note") else ""
            ready.append("%s%s" % (name, suffix))
    if not counts:
        return ""
    summary_parts = []
    for status in PACKAGE_STATUS_ORDER:
        n = counts.get(status, 0)
        if n:
            summary_parts.append("%s=%d" % (status, n))
    for status in sorted(k for k in counts if k not in PACKAGE_STATUS_ORDER):
        summary_parts.append("%s=%d" % (status, counts[status]))
    out = ["Package status: " + " ".join(summary_parts)]
    if ready:
        out.append("Submit-ready: " + "; ".join(ready[:3]))
    return "\n".join(out)


SELF_AUDIT_LABELS = {
    "runner": ("Hunter process", "The overseer supervisor (runner/hunter-supervisor.mjs) relaunches this each pass; if it stays dead read the `[overseer] hunter supervisor:` note and hunt.log. com.appleworm.hunt is a gui/<uid> LaunchAgent and cannot be kickstarted when the host has no Aqua session."),
    "overseer": ("Overseer process", "Restart com.appleworm.overseer so improvement passes continue."),
    "reaper": ("Host reaper", "Restart host_reaper before disk/log growth can wedge the M2."),
    "lead-selection": ("Hunter lead-selection lane gap", "Read selection_lanes on recent provider_call events; repair the lane gate or producer filter that leaves cycles falling through to breadth."),
    "unstageable-base-sweep": ("Unstageable required-base sweep", "A package typed a required_build no Tart base can be staged for on this host. Unjustified ones are auto-retargeted to the host-build SIP-on base; advisory-justified ones wait for the seed (needs-seed-final-transition). Inspect with ./bin/appleworm-mem package-status -sweep-unstageable."),
    "shipping-blockers": ("Held-package shipping-blocker census", "Route the autonomously-actionable held packages (vm/code-actionable) to a verify-vm/package-repair run; set a typed blocker_class on any unclassified hold."),
    "claude-refusal-spike": ("Claude refusal spike", "Hunt workers on the claude backend are declining cycles on content/alignment grounds (typed failure_class=content-flag, backend=claude). The overseer files a source request for prompt framing / classifier review; do NOT pause the backend or retire the refused leads."),
    "payout-loop-open": ("Payout loop open", "Sent packages have no recorded Apple verdict, so the reward loop optimizes internal proxies instead of real bounties. Run `appleworm-mem verdict sync -dry-run`, then `appleworm-mem verdict sync` to ingest the Apple dispositions already written into submissions/*/PACKAGE_STATUS.json notes, and `appleworm-mem verdict record` for any outcome not yet written down. Record only what Apple actually returned."),
    "cycle-progress": ("Hunter output stalled", "Check the active Codex/Claude child and hunt.log tail; kill/restart only if no progress returns."),
    "codex-child-age": ("Over-age Codex child", "Let self-audit kill stale child groups, then confirm the hunt loop starts a fresh pass."),
    "hunt.log-size": ("hunt.log too large", "Rotate or trim logs after preserving evidence-bearing lines."),
    "disk": ("Disk space low", "Run host-reaper/resource audit; remove configured stale reclaim roots while preserving protected Tart bases and evidence, then verify appleworm-mem doctor."),
    "host-seed": ("Host behind macOS seed", "The runtime host trails the newest build its enrolled developer seed offers; the Tart SIP bases can only track the build the host is on. Operator policy 2026-11-12: the runtime host auto-updates to the latest seed -- com.appleworm.host-autoupdate (hourly) installs it and restarts, then com.appleworm.tart-base-refresh rebuilds the SIP bases. A sustained WARN means auto-update is failing; read logs/host-seed-autoupdate.log or force scripts/host-seed-autoupdate.sh. Disable with APPLEWORM_HOST_AUTOUPDATE=0."),
    "host-disk-census": ("Host disk census", "Read data/host_disk_census.json (typed rows: reclaim_class, bytes, size_basis, outcome). claim-idle => route the named package's VM step so the pinned guest is used; needs-privilege/failed => read the host-reclaim lines in logs/host-reaper.log; pending waste => the kill switch (APPLEWORM_HOST_RECLAIM=0 or host_reaper.host_reclaim: off) is holding the reaper back."),
    "appleworm-mem": ("appleworm-mem doctor", "Fix the failing doctor check before trusting autonomous decisions."),
    "hardcoded-submission-paths": ("Hardcoded submission paths", "Remove concrete submission IDs from executable control-plane files; derive package paths from current yield-plan/package-status/submitted-surface ledgers."),
    "overseer-report": ("Overseer report blocker", "Repair the reported deploy/test/doctor failure, then rerun deploy, doctor, and strict self-audit."),
    "push": ("Git push health", "Fix remote auth or relay deploy so M2-only changes do not fork silently."),
    "exploration": ("Exploration flat", "The loop is re-treading covered cells; rotate target/method/focus toward new code reach."),
    "frame": ("Frame stale", "Question target/methodology, not just parameters; pick a higher-payout frame."),
    "focus": ("Narrow focus file", "data/focus.json excludes productive classes; use the frame rotation unless the operator pinned it deliberately."),
    "class-coverage": ("Payout class starved", "a high-payout class (esp. memory-corruption) has not been hunted in >36h; the focus frame rotation is likely stuck -- check data/self_audit_state.json frame_focus_idx cycles through the prefer-memory frame and the daemon self_audit rotates it (max-hold backstop). Set data/focus.json focus=prefer-memory to unstick memcorrupt immediately, then confirm frame_focus_idx advances."),
    "jackalope-managed": ("Managed Jackalope campaign", "Restage tracked campaign assets and restart com.appleworm.jackalope if scratch drifted."),
    "jackalope-progress": ("Jackalope coverage stalled", "Fuzzer is alive but exec/coverage did not move; fix harness, corpus, timeout, or target before trusting parser coverage."),
    "resource-guard": ("Host resource guard", "Reduce or stop sustained fuzzing until disk, memory, CPU, and output size return inside policy."),
    "research-intel-needs-diff": ("Research-intel needs-diff rot", "Promote high-signal cues to queued-diff or defer stale lower-priority ones with a build-bounded reason; inspect data/intel/apple_research_state.json."),
    "apple-cves-uncertified-diff": ("Apple CVE certification rot", "A diffed row's artifact no longer backs its certification (stale analyzer identity or missing kernel-level section), so it reads COVERED while its bug class was never diffed. self_audit auto-runs 'appleworm-mem apple-cves audit -fix-uncertified' to demote those rows to needs-diff/queued-diff; a CRIT here means that actuator itself is failing."),
    "apple-cves-needs-diff": ("Apple CVE lifecycle rot", "High-signal apple-cves rows (priority >= 90) have sat in the active needs-diff status past the timeout. Re-queue them for diff/reach or downgrade each with a build-bounded reason and a re-probe date; inspect with 'appleworm-mem apple-cves matrix -status needs-diff -n 0 -json'."),
    "apple-cve-miss-review": ("Apple CVE miss-review debt", "Review published CVEs backward and forward; close each with typed root-cause, APPLEWORM change, and evidence via apple-cves mark-miss-review."),
    "apple-cve-miss-review-producer": ("Apple CVE miss-review producer dark", "Rows need a prescribed obligation but NOTHING is bound: the hourly -fix-miss-review actuator is stalling. Check the runtime host's miss_review_actuator_ts state key and the actuator log for a timeout; a timed-out actuator persists nothing, so every row parks in-progress/prescribed-fix-pending invisibly. Gate with 'appleworm-mem apple-cves audit -strict -json' (miss_review_obligation_bound)."),
    "apple-cve-miss-review-obligation": ("Apple CVE false-green closure", "A completed miss review is bound only to lifecycle state, not a current machine-checkable obligation: it must name a repository-relative prescribed ledger path whose exact match key is present and must not rest on a needs-diff/unmapped state. Reset false-green rows to in-progress, land the durable edit, then re-close; gate with 'appleworm-mem apple-cves audit -strict -json'."),
    "parser-audit-completeness": ("Parser audit completeness", "Re-open the bounded parser audit; enumerate every fixed-width switch arm from source/disassembly before accepting NEG."),
    "parser-audit-coverage": ("Parser audit coverage", "Repair malformed structured parser coverage blocks before accepting parser NEG/HOLD migrations."),
    "escalation-resource-rot": ("Escalation resource rot", "Resource-parked escalations rot forever: the autonomous filter removes them and only a lead-scoped delta clears them. When the admission oracle shows the producer launches, re-probe a bounded batch (per-lead re-lease); never fleet-clear."),
    "escalation-capability-stale": ("Resource-blocker capability stale", "A resource-blocker subtype's oldest park has sat well past the normal rot window with the measured capability still negative. Investigate whether the resource is genuinely broken (for gui-session: run a real verify-vm -profile gui-victim attempt and inspect the guest Aqua proof) rather than leaving it parked indefinitely."),
    "parser-audit-backlog": ("Parser audit backlog", "Convert open legacy parser NEG/sweep artifacts to structured parser audit blocks or re-open their residual arms."),
}


def self_audit_label(key):
    if key.startswith("method-marker:"):
        return ("Stale method marker", "Refresh data/active_methods.json from a live mapped-leaf driver or remove the stale marker.")
    if key.startswith("method:"):
        return ("Method campaign health", "Keep only mapped-leaf, structure-preserving, coverage-guided campaigns alive.")
    return SELF_AUDIT_LABELS.get(key, (key, "Inspect logs/self-audit.log and the named component."))


def self_audit_alert_line(level, key, detail):
    icon = ":rotating_light:" if level == "CRIT" else ":warning:"
    title, next_action = self_audit_label(key)
    return "%s %s\nObserved: %s\nNext: %s" % (icon, title, detail, next_action)


def self_audit_action_line(action):
    return ":wrench: Auto action\nDone: %s" % action


def self_audit_alert_detail(detail):
    return re.sub(r"\s+", " ", detail or "").strip()


def self_audit_doctor_warn_labels(detail):
    detail = self_audit_alert_detail(detail)
    m = re.search(r"\bdoctor\s+WARN:\s*(.+)", detail, re.I)
    if not m:
        return []
    return self_audit_doctor_marker_labels(m.group(1), "WARN")


def self_audit_doctor_problem_labels(detail):
    detail = self_audit_alert_detail(detail)
    m = re.search(r"\bdoctor\s+(WARN|FAIL):\s*(.+)", detail, re.I)
    if not m:
        return []
    return self_audit_doctor_marker_labels(m.group(2), m.group(1))


def self_audit_doctor_marker_labels(body, marker):
    marker = re.escape(str(marker or "").upper())
    labels = []
    for wm in re.finditer(r"\[%s\]\s*([^;\n]+)" % marker, body, re.I):
        label = re.split(r"\s+(?:\u2014|\u2013|-)\s+", wm.group(1).strip(), maxsplit=1)[0].strip().lower()
        if label and label not in labels:
            labels.append(label)
    return labels


# Findings whose detail embeds a volatile count / rotating sample list that must NOT
# drive the recovery fingerprint. Collapsing them to a stable per-key identity stops
# the "resolved -> re-fires -> resolved" green stream a moving counter would otherwise
# manufacture; a genuine recovery (the finding leaving the active set) still posts once.
COUNT_VOLATILE_IDENTITY_KEYS = frozenset({
    "unstageable-base-sweep",
    "quicklook-handler-coverage",
    "spotlight-importer-coverage",
    "package-hold-timeout",
    "submitted-surface-recording",
    "payout-loop-open",
    "claude-refusal-spike",
    # These embed volatile counts/timestamps in their detail (last completion Nh ago,
    # required=N in-progress=N, free NGB / Nh ago, held=N), so the default
    # level:key:detail identity churned the dedup fingerprint every run and re-posted
    # the SAME warning to Slack each cycle. Collapse to stable level:key identity: each
    # posts once when it appears + once when it clears, with the live count in the body.
    "host-seed",
    "apple-cve-miss-review",
    "variant-stage-blocked",
    "shipping-blockers",
    "operator-review-completion",
})


def self_audit_alert_identities(alert):
    level, key, detail = alert
    detail = self_audit_alert_detail(detail)
    if key == "push":
        low = detail.lower()
        branch_m = re.search(r"\bGitHub\s+([A-Za-z0-9._/-]+)", detail)
        branch = branch_m.group(1).lower() if branch_m else "unknown-branch"
        if re.search(r"\b\d+\s+commit\(s\)\s+(?:ready to push|unpushed)\b", detail):
            if "dry-run push failed" in low:
                mode = "dry-run-failed"
            elif "dry-run ok" in low or "ready to push" in low:
                mode = "dry-run-ok"
            else:
                mode = "dry-run-unknown"
            return ["%s:%s:github-unpushed:%s:%s" % (level, key, branch, mode)]
        if "cannot read/push remote" in low:
            return ["%s:%s:remote-unreachable" % (level, key)]
        if "could not be refreshed" in low:
            return ["%s:%s:fetch-failed:%s" % (level, key, branch)]
        if "origin is not github ssh" in low:
            return ["%s:%s:origin-not-github-ssh" % (level, key)]
    if key == "appleworm-mem":
        marker_m = re.search(r"\bdoctor\s+(WARN|FAIL):", detail, re.I)
        marker = marker_m.group(1).upper() if marker_m else "WARN"
        labels = self_audit_doctor_problem_labels(detail)
        if labels:
            prefix = "%s:%s:doctor %s:" % (level, key, marker)
            stable = prefix + "|".join("[%s] %s" % (marker, label) for label in sorted(labels))
            legacy = [prefix + "[%s] %s" % (marker, label) for label in labels]
            return [stable] + [x for x in legacy if x != stable]
    if key in COUNT_VOLATILE_IDENTITY_KEYS:
        # These findings embed a live count + a rotating sample list in their detail
        # (uncovered-facet totals, hold/routed tallies). The recovery fingerprint
        # must key on the finding's identity, not that volatile count -- otherwise a
        # count wiggle churns the fingerprint and manufactures a health-resolved ping
        # every pass without anything actually being repaired. The count stays in the
        # human-readable alert body; only the dedup/recovery key is stabilized.
        return ["%s:%s" % (level, key)]
    return ["%s:%s:%s" % (level, key, detail)]


def self_audit_alert_identity(alert):
    return self_audit_alert_identities(alert)[0]


def self_audit_alert_fingerprint_for_identity(identity):
    return hashlib.sha256(identity.encode("utf-8", "replace")).hexdigest()[:20]


def self_audit_alert_identity_fingerprints(alert):
    out = []
    seen = set()
    for identity in self_audit_alert_identities(alert):
        fp = self_audit_alert_fingerprint_for_identity(identity)
        if fp in seen:
            continue
        seen.add(fp)
        out.append((fp, identity))
    return out


def self_audit_alert_fingerprint(alert):
    return self_audit_alert_fingerprint_for_identity(self_audit_alert_identity(alert))


def self_audit_legacy_alert_fingerprint(alert):
    level, key, detail = alert
    text = "%s:%s:%s" % (level, key, self_audit_alert_detail(detail))
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:20]


def self_audit_alert_last_unix(rec):
    try:
        if isinstance(rec, dict):
            return int(rec.get("last_unix", 0) or 0)
        return int(rec or 0)
    except Exception:
        return 0


def self_audit_matching_alert_last_unix(posted, alert):
    identities = set(self_audit_alert_identities(alert))
    best = 0
    for rec in posted.values():
        if not isinstance(rec, dict):
            continue
        rec_alert = (rec.get("level", ""), rec.get("key", ""), rec.get("detail", ""))
        rec_identities = set(self_audit_alert_identities(rec_alert))
        if rec.get("identity"):
            rec_identities.add(rec.get("identity"))
        extra_identities = rec.get("identities", [])
        if isinstance(extra_identities, list):
            rec_identities.update(x for x in extra_identities if isinstance(x, str))
        if rec_identities & identities:
            best = max(best, self_audit_alert_last_unix(rec))
    return best


def self_audit_store_alert_record(posted, fp, alert, ts, **extra):
    level, key, detail = alert
    rec = {
        "last_unix": int(ts),
        "level": level,
        "key": key,
        "detail": self_audit_alert_detail(detail)[:240],
        "identity": self_audit_alert_identity(alert),
    }
    rec.update(extra)
    posted[fp] = rec


def self_audit_alert_seen_unix(rec):
    if isinstance(rec, dict):
        try:
            return int(rec.get("last_seen_unix", 0) or 0)
        except Exception:
            return 0
    return 0


def self_audit_store_seen_alert_record(posted, fp, alert, ts, **extra):
    level, key, detail = alert
    prev = posted.get(fp)
    rec = dict(prev) if isinstance(prev, dict) else {}
    rec.update({
        "level": level,
        "key": key,
        "detail": self_audit_alert_detail(detail)[:240],
        "identity": self_audit_alert_identity(alert),
        "last_seen_unix": int(ts),
    })
    rec.update(extra)
    posted[fp] = rec


def self_audit_due_alerts(alerts, posted, ts):
    posted = posted if isinstance(posted, dict) else {}
    keep_after = ts - max(SELF_AUDIT_ALERT_REMINDER_SEC * 8, 7 * 24 * 3600)
    next_posted = {
        fp: rec for fp, rec in posted.items()
        if max(self_audit_alert_last_unix(rec), self_audit_alert_seen_unix(rec)) >= keep_after
    }
    due = []
    for alert in alerts:
        fp = self_audit_alert_fingerprint(alert)
        identity_fps = self_audit_alert_identity_fingerprints(alert)
        stable_direct_last = self_audit_alert_last_unix(next_posted.get(fp))
        identity_direct_last = max(
            [self_audit_alert_last_unix(next_posted.get(identity_fp)) for identity_fp, _ in identity_fps] or [0]
        )
        legacy_direct_last = self_audit_alert_last_unix(next_posted.get(self_audit_legacy_alert_fingerprint(alert)))
        direct_last = max(stable_direct_last, identity_direct_last, legacy_direct_last)
        last = max(direct_last, self_audit_matching_alert_last_unix(next_posted, alert))
        if last and stable_direct_last < last:
            for identity_fp, identity in identity_fps:
                self_audit_store_alert_record(next_posted, identity_fp, alert, last, identity=identity, migrated=True)
        if last and ts - last < SELF_AUDIT_ALERT_REMINDER_SEC:
            continue
        due.append(alert)
    return due, next_posted


def self_audit_mark_alerts_posted(alerts, posted, ts):
    posted = posted if isinstance(posted, dict) else {}
    next_posted = dict(posted)
    for alert in alerts:
        identities = self_audit_alert_identities(alert)
        for fp, identity in self_audit_alert_identity_fingerprints(alert):
            self_audit_store_alert_record(next_posted, fp, alert, ts, identity=identity, identities=identities)
    return next_posted


def self_audit_seed_seen_alerts(alerts, posted, ts):
    posted = posted if isinstance(posted, dict) else {}
    next_posted = dict(posted)
    for alert in alerts:
        fp = self_audit_alert_fingerprint(alert)
        identity_fps = self_audit_alert_identity_fingerprints(alert)
        stable_direct_last = self_audit_alert_last_unix(next_posted.get(fp))
        identity_direct_last = max(
            [self_audit_alert_last_unix(next_posted.get(identity_fp)) for identity_fp, _ in identity_fps] or [0]
        )
        legacy_direct_last = self_audit_alert_last_unix(next_posted.get(self_audit_legacy_alert_fingerprint(alert)))
        direct_last = max(stable_direct_last, identity_direct_last, legacy_direct_last)
        last = max(direct_last, self_audit_matching_alert_last_unix(next_posted, alert))
        if last:
            if stable_direct_last < last:
                for identity_fp, identity in identity_fps:
                    self_audit_store_alert_record(next_posted, identity_fp, alert, last, identity=identity, migrated=True)
            continue
        identities = self_audit_alert_identities(alert)
        for identity_fp, identity in identity_fps:
            self_audit_store_seen_alert_record(next_posted, identity_fp, alert, ts, identity=identity, identities=identities, seeded=True)
    return next_posted


SLACK_SUPPRESSED_HEALTH_KEYS = {
    "exploration",
    "frame",
    "focus",
    "jackalope-progress",
}

SELF_AUDIT_PROBLEM_LEVELS = {"CRIT", "WARN", "FAIL"}


def self_audit_slack_visible_key(key):
    return key not in SLACK_SUPPRESSED_HEALTH_KEYS


def maintenance_restart_marker():
    try:
        age = max(0, now() - int(os.path.getmtime(MAINTENANCE_RESTART_MARKER)))
    except Exception:
        return False, ""
    if age > MAINTENANCE_RESTART_GRACE_SEC:
        return False, ""
    detail = ""
    try:
        detail = open(MAINTENANCE_RESTART_MARKER).read(240).strip().splitlines()[0]
    except Exception:
        pass
    if not detail:
        detail = "runtime restart"
    return True, "%s marker age %ds/%ds" % (detail[:120], age, MAINTENANCE_RESTART_GRACE_SEC)


def maintenance_restart_origin_ts(text):
    """Epoch of the restart a marker/state/log detail announces.

    Every producer writes the marker as ``... restart <UTC ISO8601>Z``, so the restart
    event itself is the stable anchor. Ageing maintenance evidence against that origin
    keeps a re-echoed suppression line from extending its own window forever, which is
    what let one deploy silence runtime-health alerts indefinitely.
    """
    m = re.search(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})Z", text or "")
    if not m:
        return 0
    try:
        return int(calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")))
    except Exception:
        return 0


def maintenance_recent_from_state(st, ts):
    try:
        last = int(st.get("maintenance_active_ts", 0) or 0)
    except Exception:
        last = 0
    if last <= 0:
        return False, ""
    age = max(0, int(ts) - last)
    if age > MAINTENANCE_RESTART_GRACE_SEC:
        return False, ""
    detail = str(st.get("maintenance_detail", "") or "runtime restart").strip()
    return True, "%s last seen %ds/%ds ago" % (
        detail[:120],
        age,
        MAINTENANCE_RESTART_GRACE_SEC,
    )


def maintenance_recent_from_log(ts):
    try:
        with open(LOG, errors="replace") as f:
            lines = f.readlines()[-120:]
    except Exception:
        return False, ""
    marker_re = re.compile(
        r"(deploy maintenance restart marker age=|deploy-m2 runtime restart .* marker age \d+s/\d+s)",
        re.I,
    )
    for line in reversed(lines):
        if not marker_re.search(line):
            continue
        m = re.match(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})", line)
        if not m:
            continue
        try:
            seen = int(time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")))
        except Exception:
            continue
        origin = maintenance_restart_origin_ts(line)
        age = max(0, int(ts) - (origin or seen))
        if age <= MAINTENANCE_RESTART_GRACE_SEC:
            return True, "deploy restart evidence in self-audit log at %s, %ds/%ds ago" % (
                m.group(1),
                age,
                MAINTENANCE_RESTART_GRACE_SEC,
            )
        return False, ""
    return False, ""


def maintenance_window(st, ts, marker=None):
    """Single deploy-maintenance authority for one self-audit run.

    Liveness classification and Slack suppression must read the SAME window. When they
    diverged, a run could write ``CRIT overseer DEAD`` into data/self_audit_summary.json
    while the very same run logged that it was suppressing that alert as an expected
    deploy restart; the phantom CRIT then became a pipeline alert and a structured issue
    row that burned an overseer pass.
    """
    active, detail = marker if marker is not None else maintenance_restart_marker()
    if active:
        return True, detail
    recent, recent_detail = maintenance_recent_from_state(st, ts)
    if recent:
        return True, recent_detail
    log_recent, log_detail = maintenance_recent_from_log(ts)
    if log_recent:
        return True, log_detail
    return False, ""


def self_audit_recovered_text(keys):
    labels = []
    for key in sorted(keys):
        title, _ = self_audit_label(key)
        labels.append("%s (%s)" % (title, key))
    return ", ".join(labels)


def self_audit_recovery_identities(alert):
    level, key, detail = alert
    if key == "appleworm-mem":
        labels = self_audit_doctor_problem_labels(detail)
        if labels:
            return [
                "%s:doctor-check:%s" % (key, label)
                for label in sorted(labels)
            ]
    return [self_audit_alert_identity(alert)]


def self_audit_recovery_identity_fingerprint(identity):
    return hashlib.sha256(("recovered:" + identity).encode("utf-8", "replace")).hexdigest()[:20]


def self_audit_recovery_active_records(alerts, ts):
    records = {}
    for alert in alerts:
        level, key, detail = alert
        if not self_audit_slack_visible_key(key):
            continue
        for identity in self_audit_recovery_identities(alert):
            fp = self_audit_recovery_identity_fingerprint(identity)
            records[fp] = {
                "identity": identity,
                "level": level,
                "key": key,
                "detail": self_audit_alert_detail(detail)[:240],
                "last_seen_unix": int(ts),
            }
    return records


def self_audit_recovery_record_identities(rec):
    rec = rec if isinstance(rec, dict) else {}
    key = str(rec.get("key", "") or "")
    identities = []

    def add(value):
        value = str(value or "").strip()
        if value and value not in identities:
            identities.append(value)

    add(rec.get("identity", ""))
    for value in rec.get("identities", []) if isinstance(rec.get("identities", []), list) else []:
        add(value)

    if key == "appleworm-mem":
        if any(re.search(r"\bdoctor-check:\s*.+$", value) for value in identities):
            return identities
        for value in list(identities) + [str(rec.get("detail", "") or "")]:
            for label in self_audit_doctor_problem_labels(value):
                add("%s:doctor-check:%s" % (key, label))
    return identities


def self_audit_recovery_record_fingerprints(rec):
    return {
        self_audit_recovery_identity_fingerprint(identity)
        for identity in self_audit_recovery_record_identities(rec)
    }


def self_audit_recovery_record_is_unspecific_doctor(rec):
    rec = rec if isinstance(rec, dict) else {}
    if str(rec.get("key", "") or "") != "appleworm-mem":
        return False
    identities = self_audit_recovery_record_identities(rec)
    if any(re.search(r"\bdoctor-check:\s*.+$", identity) for identity in identities):
        return False
    raw = " ".join(
        str(value or "")
        for value in [rec.get("identity", ""), rec.get("detail", "")]
        + (rec.get("identities", []) if isinstance(rec.get("identities", []), list) else [])
    )
    return re.search(r"\bdoctor\s+(?:WARN|FAIL)\b", raw, re.I) is not None


def self_audit_current_has_doctor_problem(cur_active):
    for rec in cur_active.values():
        if not isinstance(rec, dict) or str(rec.get("key", "") or "") != "appleworm-mem":
            continue
        identities = self_audit_recovery_record_identities(rec)
        if any(re.search(r"\bdoctor-check:\s*.+$", identity) for identity in identities):
            return True
        raw = " ".join(
            str(value or "")
            for value in [rec.get("identity", ""), rec.get("detail", "")]
            + (rec.get("identities", []) if isinstance(rec.get("identities", []), list) else [])
        )
        if re.search(r"\bdoctor\s+(?:WARN|FAIL)\b", raw, re.I):
            return True
    return False


def self_audit_recovery_line(rec):
    key = str(rec.get("key", "") or "")
    title, _ = self_audit_label(key)
    label = title
    if key == "appleworm-mem":
        for identity in self_audit_recovery_record_identities(rec):
            m = re.search(r"\bdoctor-check:\s*(.+)$", identity)
            if m:
                label = "appleworm-mem doctor: " + m.group(1).strip()
                break
    return (
        ":white_check_mark: APPLEWORM health resolved\n"
        "Resolved: %s\n"
        "Next: No operator action; self-audit will page again if it regresses."
        % label
    )


def self_audit_due_recoveries(prev_active, cur_active, posted, ts, suppressed_alert_keys=None):
    prev_active = prev_active if isinstance(prev_active, dict) else {}
    cur_active = cur_active if isinstance(cur_active, dict) else {}
    posted = posted if isinstance(posted, dict) else {}
    suppressed_alert_keys = set(suppressed_alert_keys or [])
    next_posted = dict(posted)
    keep_after = ts - max(SELF_AUDIT_ALERT_REMINDER_SEC * 8, 7 * 24 * 3600)
    next_posted = {
        fp: int(last) for fp, last in next_posted.items()
        if isinstance(last, (int, float)) and int(last) >= keep_after
    }
    due = []
    for fp, rec in sorted(prev_active.items()):
        if not isinstance(rec, dict):
            continue
        if fp in cur_active or self_audit_recovery_record_fingerprints(rec).intersection(cur_active.keys()):
            continue
        key = str(rec.get("key", "") or "")
        if self_audit_recovery_record_is_unspecific_doctor(rec) and self_audit_current_has_doctor_problem(cur_active):
            continue
        if key in suppressed_alert_keys or not self_audit_slack_visible_key(key):
            continue
        try:
            last_seen = int(rec.get("last_seen_unix", 0) or 0)
        except Exception:
            last_seen = 0
        if int(next_posted.get(fp, 0) or 0) >= last_seen:
            continue
        due.append((fp, self_audit_recovery_line(rec)))
    return due, next_posted


def self_audit_mark_recoveries_posted(due, posted, ts):
    posted = posted if isinstance(posted, dict) else {}
    next_posted = dict(posted)
    for fp, _line in due:
        next_posted[fp] = int(ts)
    return next_posted


def self_audit_slack_visible_action(action):
    return str(action or "").startswith("managed jackalope ")


def self_audit_finding_to_json(finding):
    lvl, key, detail, code, *rest = finding
    meta = rest[0] if rest and isinstance(rest[0], dict) else {}
    row = {"level": lvl, "key": key, "detail": detail}
    if code:
        row["code"] = code
    for k, v in meta.items():
        if v is not None:
            row[k] = v
    return row


def self_audit_slack_plan(prev_alert, findings, actions, fin_age_h, suppressed_alert_keys=None, prev2_alert=None):
    suppressed_alert_keys = set(suppressed_alert_keys or [])
    cur_alert = set(k for (lvl, k, d, *_) in findings if lvl in SELF_AUDIT_PROBLEM_LEVELS)
    sticky_alert = set()
    if "frame" in prev_alert and fin_age_h >= FRAME_STALE_H:
        # During frame-rotation cooldown the summary reports frame as OK, but the stale
        # condition has not recovered until a new finding resets last_finding_unix.
        sticky_alert.add("frame")
    effective_cur_alert = (cur_alert | sticky_alert) - suppressed_alert_keys
    if prev2_alert is None:
        # Backward-compatible single-pass transition mode (used by unit tests).
        prev2_alert = set()
        confirmed_new = cur_alert - prev_alert
        recovered_prev_set = prev_alert
    else:
        # Require a problem level to persist for two consecutive self-audit passes before
        # paging Slack. This swallows transient migration/setup flaps (e.g. legacy
        # plaintext control files mid-conversion) and their immediate "resolved" echoes.
        prev2_alert = set(prev2_alert or [])
        confirmed_new = (cur_alert & prev_alert) - prev2_alert
        recovered_prev_set = prev_alert & prev2_alert
    new_alerts = [
        (lvl, k, d) for (lvl, k, d, *_) in findings
        if lvl in SELF_AUDIT_PROBLEM_LEVELS
        and k in confirmed_new
        and k not in suppressed_alert_keys
        and self_audit_slack_visible_key(k)
    ]
    slack_actions = [a for a in actions if self_audit_slack_visible_action(a)]
    recovered = [
        k for k in recovered_prev_set
        if k not in effective_cur_alert
        and k not in suppressed_alert_keys
        and self_audit_slack_visible_key(k)
    ]
    return new_alerts, slack_actions, recovered, effective_cur_alert


FLAP_WINDOW_SEC = int(env_float("APPLEWORM_SELF_AUDIT_FLAP_WINDOW_SEC", 900))
FLAP_MIN_TRANSITIONS = int(env_float("APPLEWORM_SELF_AUDIT_FLAP_MIN_TRANSITIONS", 4))
FLAP_COOLDOWN_SEC = int(env_float("APPLEWORM_SELF_AUDIT_FLAP_COOLDOWN_SEC", 1800))


WARN_HYSTERESIS_TICKS = int(env_float("APPLEWORM_SELF_AUDIT_WARN_HYSTERESIS_TICKS", 1))


def apply_warn_hysteresis(findings, st):
    """Rising-edge debounce on WARN findings: a check that is WARN for a single tick
    (transient state -- the hunter walling a lead, autostage staging a build, a resource
    blocker re-accruing) must NOT flip the reported WARN set every tick. A WARN surfaces
    only after WARN_HYSTERESIS_TICKS consecutive WARN observations; any non-WARN tick
    resets its streak. CRIT/FAIL always surface immediately (never debounce a dead daemon).
    A held WARN is emitted as OK with a debounced_from marker so the check stays present and
    auditable but does not count/route/alert. Chronic flappers are still caught by
    self_audit_flap_lines. Streak state persists in st['warn_hysteresis']."""
    try:
        ticks = max(1, int(WARN_HYSTERESIS_TICKS))
    except Exception:
        ticks = 2
    if ticks <= 1:
        return findings
    hys = st.setdefault("warn_hysteresis", {})
    seen = set()
    out = []
    for f in findings:
        lvl, key = f[0], f[1]
        seen.add(key)
        if lvl in ("CRIT", "FAIL"):
            hys.pop(key, None)
            out.append(f)
            continue
        if lvl == "WARN":
            streak = int(hys.get(key, 0) or 0) + 1
            hys[key] = streak
            if streak >= ticks:
                out.append(f)
            else:
                detail = f[2] if len(f) > 2 else ""
                code = f[3] if len(f) > 3 else ""
                out.append(("OK", key, detail, code, {"debounced_from": "WARN", "warn_streak": streak, "warn_hysteresis_ticks": ticks}))
        else:
            hys.pop(key, None)
            out.append(f)
    for key in list(hys.keys()):
        if key not in seen:
            hys.pop(key, None)
    return out


def self_audit_flap_lines(st, new_alerts, recovered, ts):
    events = st.get("flap_events", {}) if isinstance(st.get("flap_events", {}), dict) else {}
    last_slack = st.get("flap_slack_ts", {}) if isinstance(st.get("flap_slack_ts", {}), dict) else {}
    transition_keys = set(k for (_, k, _) in new_alerts) | set(recovered)
    cutoff = ts - FLAP_WINDOW_SEC
    lines = []
    for key in sorted(set(events) | transition_keys):
        vals = [int(v) for v in events.get(key, []) if isinstance(v, (int, float)) and int(v) >= cutoff]
        if key in transition_keys:
            vals.append(ts)
        events[key] = vals[-16:]
        last = int(last_slack.get(key, 0) or 0)
        if len(vals) >= FLAP_MIN_TRANSITIONS and (last <= 0 or ts - last >= FLAP_COOLDOWN_SEC):
            title, next_action = self_audit_label(key)
            lines.append(
                ":rotating_light: APPLEWORM self-audit flapping\n"
                "Observed: %s toggled %d time(s) in %dm\n"
                "Next: Inspect root cause instead of treating recoveries as healthy. %s"
                % (title, len(vals), max(1, FLAP_WINDOW_SEC // 60), next_action)
            )
            last_slack[key] = ts
    return lines, events, last_slack


def latest_cycle():
    path = os.path.join(ROOT, "hunt.log")
    pattern = re.compile(r"hunt cycle (\d+)")
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            pos = fh.tell()
            carry = b""
            chunk_size = 1024 * 1024
            while pos > 0:
                read_size = min(chunk_size, pos)
                pos -= read_size
                fh.seek(pos)
                # Active child output can push the cycle header far behind a small shell tail.
                block = fh.read(read_size).replace(b"\x00", b"") + carry
                text = block.decode("utf-8", "ignore")
                matches = pattern.findall(text)
                if matches:
                    return int(matches[-1])
                carry = block[:128]
    except Exception:
        return -1
    return -1


def jsonl_count(path):
    try:
        return sum(1 for ln in open(path) if ln.strip())
    except Exception:
        return 0


def coverage_count():
    try:
        return len(json.load(open(os.path.join(LEARN, "coverage.json"))))
    except Exception:
        return 0


def coverage_activity_unix():
    try:
        rows = json.load(open(os.path.join(LEARN, "coverage.json")))
        if not isinstance(rows, dict):
            return 0
        return max(
            (int(row.get("last_unix", 0) or 0) for row in rows.values() if isinstance(row, dict)),
            default=0,
        )
    except Exception:
        return 0


def coverage_recovery_available():
    """Return whether coverage-flat has a concrete nonterminal recovery cell.

    None means the oracle could not be read, which must preserve the warning.
    """
    raw = sh(
        "cd %s && ./bin/appleworm-mem coverage -gaps -json 2>/dev/null"
        % shell_quote(ROOT),
        timeout=30,
    )
    try:
        cells = json.loads(raw)
    except Exception:
        return None
    if cells is None:
        cells = []
    if not isinstance(cells, list):
        return None

    feedback_records = None

    def evidence_exists(cell):
        evidence = str(cell.get("evidence", "")).strip()
        if not evidence:
            return False
        if not os.path.isabs(evidence):
            evidence = os.path.join(ROOT, evidence)
        return os.path.isfile(evidence)

    for cell in cells:
        if not isinstance(cell, dict):
            continue
        tier = str(cell.get("outcome_tier", "")).strip()
        if (
            bool(cell.get("walled"))
            or coverage_recovery_terminal_tier(tier)
            or coverage_recovery_artifact_positive_tier(tier)
            or not str(cell.get("class", "")).strip()
            or not str(cell.get("method", "")).strip()
            or not str(cell.get("location", "")).strip()
            or not tier
            or not evidence_exists(cell)
        ):
            continue
        if feedback_records is None:
            feedback_records = coverage_recovery_feedback_records()
        if coverage_recovery_provenance_mismatch(cell, feedback_records):
            continue
        return True
    return False


def coverage_recovery_terminal_tier(tier):
    return str(tier).strip().lower() in {"rejected", "crashed", "crashed-neg"}


def coverage_recovery_artifact_positive_tier(tier):
    return str(tier).strip().lower() in {"leaked", "flagged", "promoted"}


def coverage_recovery_feedback_records():
    path = os.path.join(LEARN, "feedback.jsonl")
    rows = []
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                if isinstance(row, dict):
                    rows.append(row)
    except Exception:
        pass
    return rows


def coverage_recovery_provenance_mismatch(cell, records):
    evidence = str(cell.get("evidence", "")).strip()
    build = str(cell.get("build", "")).strip()
    if not evidence or not build:
        return False
    for record in reversed(records or []):
        if str(record.get("kind", "")).strip().lower() != "observation":
            continue
        if str(record.get("artifact", "")).strip() != evidence:
            continue
        for field in str(record.get("provenance", "")).split(";"):
            key, sep, value = field.strip().partition("=")
            if sep and key.strip().lower() == "target_build":
                target_build = value.strip()
                return bool(target_build and target_build.lower() != build.lower())
        return True
    return False


def memcorrupt_last_hunted_unix():
    # Max observe timestamp across the memory-corruption classes (structured `class` + `unix` in
    # the outcomes ledger -- no prose matching). Detects the highest-payout category being starved
    # by a stuck focus frame (the 98h bug the loop could not previously see).
    latest = 0
    try:
        for _l in open(os.path.join(LEARN, "outcomes.jsonl")):
            _l = _l.strip()
            if not _l:
                continue
            try:
                _r = json.loads(_l)
            except Exception:
                continue
            if str(_r.get("class", "")).strip() in ("memory-safety-codec", "integer-overflow", "type-confusion"):
                _u = int(_r.get("unix", 0) or 0)
                if _u > latest:
                    latest = _u
    except Exception:
        pass
    return latest


def last_finding_unix():
    try:
        rows = [json.loads(l) for l in open(os.path.join(LEARN, "findings.jsonl")) if l.strip()]
        return max((int(r.get("unix", 0)) for r in rows), default=0)
    except Exception:
        return 0


# Self-planted loopback markers left behind when a gating/dup-audit dry-run illegally banked a live
# `observe -outcome leaked` (root cause commit b5020e4). A finding whose only evidence is one of these
# is a PHANTOM reward row: it inflates the reward signal and can scaffold a bogus submissions/ package.
PHANTOM_REWARD_MARKERS = ("gatecheck-sibling-noop", "overseer-verify-inline", "overseer-token")


def phantom_finding_rows():
    # Count reward-banking rows in findings.jsonl carrying a self-planted loopback marker. The loop is
    # told (931c464) to leave these as operator-prune candidates rather than delete its own ledger, so
    # self_audit surfaces the count for a human to prune. Substring match is safe: these tokens are
    # synthetic and never appear in a genuine captured-artifact finding.
    p = os.path.join(LEARN, "findings.jsonl")
    n = 0
    try:
        for ln in open(p):
            s = ln.strip()
            if s and any(m in s for m in PHANTOM_REWARD_MARKERS):
                n += 1
    except Exception:
        return 0
    return n


def proc_alive_from_output(pat, pgrep_out, ps_out, me=None):
    rx = re.compile(pat, re.I)
    for line in (pgrep_out or "").splitlines():
        parts = line.strip().split(None, 1)
        try:
            pid = int(parts[0])
        except Exception:
            continue
        if pid == me:
            continue
        cmd = parts[1] if len(parts) > 1 else ""
        if cmd:
            if "scripts/self_audit.py" in cmd or "pgrep -f" in cmd:
                continue
            if not rx.search(cmd):
                continue
        return True
    for line in (ps_out or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
        except Exception:
            continue
        cmd = parts[1]
        if pid == me or "scripts/self_audit.py" in cmd or "pgrep -f" in cmd:
            continue
        if re.search(r"(^|\s)(?:/bin/)?(?:zsh|bash|sh)\s+-c(?:\s|$)", cmd):
            continue
        if rx.search(cmd):
            return True
    return False


class _ProbeIncomplete(object):
    """Sentinel: the probe itself did not complete, so the target state is UNKNOWN.

    Falsy, so any legacy truth test stays conservative, but identity-checkable so
    health classification never reports UNKNOWN as DEAD/FAIL. Motivating incident:
    under host load (load 15.3 on 12 cores) the 5s ``launchctl``/``lockf`` probes and
    the 120s ``appleworm-mem doctor`` probe were all starved in the same tick, and
    self-audit emitted phantom ``overseer DEAD`` + ``doctor FAIL: doctor exit 124``
    CRITs that burned an overseer pass. A killed probe is transient infra, not a
    failed check — the same "return code != proof" rule the hunt gates already obey.
    """

    __slots__ = ()

    def __bool__(self):
        return False

    __nonzero__ = __bool__

    def __repr__(self):
        return "PROBE_INCOMPLETE"


PROBE_INCOMPLETE = _ProbeIncomplete()


def probe_incomplete(value):
    """True only for the UNKNOWN sentinel, never for a definite negative."""
    return value is PROBE_INCOMPLETE


def probe_any(*values):
    """Combine independent liveness probes.

    True when any probe positively observed the target; PROBE_INCOMPLETE when none
    observed it and at least one probe failed to complete; False only when every
    probe ran and none saw it.
    """
    incomplete = False
    for value in values:
        if probe_incomplete(value):
            incomplete = True
            continue
        if value:
            return True
    return PROBE_INCOMPLETE if incomplete else False


def classify_liveness(
    name,
    live,
    absent_since=None,
    now_unix=None,
    confirm_sec=None,
    suffix="",
    maintenance_active=False,
    maintenance_detail="",
):
    """Map a tri-state liveness probe to a debounced ``(level, detail, absent_since)``.

    ``absent_since`` is the unix time of the FIRST consecutive completed-negative
    observation, carried in the persisted audit state. Pass ``now_unix`` to enable
    debouncing; leave it ``None`` (the default, and what :func:`probe_liveness_finding`
    does) to keep the undebounced single-sample classification.

    Semantics, in the same spirit as :data:`PROBE_INCOMPLETE`:

    * positive observation  -> OK, clock cleared.
    * PROBE_INCOMPLETE      -> WARN UNKNOWN, clock UNCHANGED (an unfinished probe is
      neither evidence of life nor of death, so it must not restart or advance the
      confirmation window).
    * maintenance restart   -> OK, clock cleared.
    * first negative        -> WARN "restart window", clock started.
    * negative, elapsed < confirm_sec -> WARN "restart window", clock kept.
    * negative, elapsed >= confirm_sec -> CRIT DEAD (confirmed absence).
    """
    if confirm_sec is None:
        confirm_sec = LIVENESS_DEAD_CONFIRM_SEC
    if probe_incomplete(live):
        return (
            "WARN",
            (
                "%s liveness UNKNOWN — probe did not complete (transient-infra); "
                "not reported DEAD without a completed probe%s" % (name, suffix)
            ),
            absent_since,
        )
    if live:
        return "OK", name + " alive" + suffix, None
    if maintenance_active:
        detail = (maintenance_detail or "deploy maintenance restart").strip()
        return "OK", "%s restart in progress — %s%s" % (name, detail, suffix), None
    if now_unix is None:
        return "CRIT", name + " DEAD" + suffix, absent_since
    try:
        first_absent = int(absent_since or 0)
    except (TypeError, ValueError):
        first_absent = 0
    if first_absent <= 0:
        first_absent = int(now_unix)
    absent_sec = max(0, int(now_unix) - first_absent)
    if absent_sec >= int(confirm_sec):
        return (
            "CRIT",
            "%s DEAD (absent %ds, confirmed across ticks)%s" % (name, absent_sec, suffix),
            first_absent,
        )
    return (
        "WARN",
        (
            "%s not observed this tick (absent %ds) — supervisor restart window; "
            "DEAD only after %ds of confirmed absence%s"
            % (name, absent_sec, int(confirm_sec), suffix)
        ),
        first_absent,
    )


def probe_liveness_finding(
    name, live, suffix="", maintenance_active=False, maintenance_detail=""
):
    """Undebounced ``(level, detail)`` wrapper over :func:`classify_liveness`."""
    level, detail, _ = classify_liveness(
        name,
        live,
        suffix=suffix,
        maintenance_active=maintenance_active,
        maintenance_detail=maintenance_detail,
    )
    return level, detail


def proc_alive(pat):
    pgrep_status = {"completed": True}
    pgrep_out = sh(
        "pgrep -fl %s 2>/dev/null" % shell_quote(pat),
        timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT,
        status=pgrep_status,
    )
    if proc_alive_from_output(pat, pgrep_out, "", me=os.getpid()):
        return True
    if not self_audit_ps_probes_enabled():
        return False if pgrep_status.get("completed", True) else PROBE_INCOMPLETE
    ps_status = {"completed": True}
    ps_out = bounded_command_output(
        ["ps", "-axo", "pid=,command="],
        timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT,
        status=ps_status,
    )
    if proc_alive_from_output(pat, "", ps_out, me=os.getpid()):
        return True
    if pgrep_status.get("completed", True) and ps_status.get("completed", True):
        return False
    return PROBE_INCOMPLETE


def critical_proc_alive(pat):
    """Probe control-plane liveness with bounded ps even when broad ps scans are disabled."""
    pgrep_status = {"completed": True}
    pgrep_out = sh(
        "pgrep -fl %s 2>/dev/null" % shell_quote(pat),
        timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT,
        status=pgrep_status,
    )
    if proc_alive_from_output(pat, pgrep_out, "", me=os.getpid()):
        return True
    ps_status = {"completed": True}
    ps_out = bounded_command_output(
        ["ps", "-axo", "pid=,command="],
        timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT,
        status=ps_status,
    )
    if proc_alive_from_output(pat, "", ps_out, me=os.getpid()):
        return True
    if pgrep_status.get("completed", True) and ps_status.get("completed", True):
        return False
    return PROBE_INCOMPLETE


def launchd_running(label):
    status = {"completed": True}
    out = sh("launchctl print %s 2>/dev/null" % shlex.quote(label), timeout=5, status=status)
    if re.search(r"\bstate = running\b", out):
        return True
    # An absent job exits non-zero with empty stdout, which IS a completed probe and a
    # definite False. Only a killed/failed probe is UNKNOWN.
    return False if status.get("completed", True) else PROBE_INCOMPLETE


def hunt_launchd_running():
    return probe_any(
        launchd_running("system/com.appleworm.hunt"),
        launchd_running("gui/%d/com.appleworm.hunt" % os.getuid()),
    )


def _lock_held(lock_name):
    """Tri-state lockf probe: held / not held / probe never completed."""
    try:
        proc = subprocess.run(
            ["lockf", "-t", "0", os.path.join(ROOT, "logs", lock_name), "/usr/bin/true"],
            capture_output=True, text=True, timeout=5,
        )
        return proc.returncode != 0 and "already locked" in ((proc.stderr or "") + (proc.stdout or "")).lower()
    except subprocess.TimeoutExpired:
        return PROBE_INCOMPLETE
    except Exception:
        return False


def hunt_lock_held():
    return _lock_held("hunt.lock")


def overseer_lock_held():
    return _lock_held("overseer.lock")


def proc_match_noise(cmd):
    low = cmd.lower()
    return (
        ("claude -p" in low and "you are appleworm" in low)
        or hunter_command(low)
        or "runner/overseer.mjs" in low
        or "scripts/run-autonomous.sh" in low
    )


def proc_running_re_from_output(pattern, out, me=None):
    rx = re.compile(pattern, re.I)
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
        except Exception:
            continue
        cmd = parts[1]
        if pid == me or "scripts/self_audit.py" in cmd or "pgrep -f" in cmd or proc_match_noise(cmd):
            continue
        if rx.search(cmd):
            return True
    return False


def proc_running_re(pattern):
    pgrep_out = sh("pgrep -fl %s 2>/dev/null" % shell_quote(pattern), timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT)
    if proc_running_re_from_output(pattern, pgrep_out, os.getpid()):
        return True
    if not self_audit_ps_probes_enabled():
        return False
    out = bounded_command_output(["ps", "ax", "-o", "pid=,command="], timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT)
    return proc_running_re_from_output(pattern, out, os.getpid())


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except Exception:
        return False


def process_rows_from_pid_command_output(out):
    rows = []
    for line in (out or "").splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2:
            continue
        try:
            pid = int(parts[0])
        except Exception:
            continue
        rows.append({"pid": pid, "ppid": 0, "pgid": pid, "age": 0, "cmd": parts[1]})
    return rows


def parse_ps_etime_seconds(value):
    value = str(value or "").strip()
    if not value:
        return 0
    days = 0
    if "-" in value:
        day_s, value = value.split("-", 1)
        try:
            days = int(day_s)
        except Exception:
            days = 0
    parts = value.split(":")
    try:
        nums = [int(p) for p in parts]
    except Exception:
        return 0
    if len(nums) == 3:
        hours, minutes, seconds = nums
    elif len(nums) == 2:
        hours = 0
        minutes, seconds = nums
    elif len(nums) == 1:
        hours = 0
        minutes = 0
        seconds = nums[0]
    else:
        return 0
    return days * 86400 + hours * 3600 + minutes * 60 + seconds


def process_table(force=False):
    if not force and not self_audit_ps_probes_enabled():
        return []
    out = bounded_command_output(
        ["ps", "-axo", "pid=,ppid=,pgid=,etime=,command="],
        timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT,
    )
    rows = []
    for line in out.splitlines():
        parts = line.strip().split(None, 4)
        if len(parts) != 5:
            continue
        try:
            rows.append({
                "pid": int(parts[0]),
                "ppid": int(parts[1]),
                "pgid": int(parts[2]),
                "age": parse_ps_etime_seconds(parts[3]),
                "cmd": parts[4],
            })
        except Exception:
            continue
    return rows


def proc_matches_re(pattern):
    rx = re.compile(pattern, re.I)
    me = os.getpid()
    matches = []
    pgrep_out = sh("pgrep -fl %s 2>/dev/null" % shell_quote(pattern), timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT)
    rows = process_rows_from_pid_command_output(pgrep_out)
    if self_audit_ps_probes_enabled():
        rows += process_table()
    for row in rows:
        cmd = str(row.get("cmd", ""))
        if row.get("pid") == me or "scripts/self_audit.py" in cmd or "pgrep -f" in cmd or proc_match_noise(cmd):
            continue
        if rx.search(cmd):
            matches.append(row)
    return matches


def hunter_active_child_work(rows=None):
    if rows is None:
        rows = process_table(force=True)
    by_pid = {int(r.get("pid", 0)): r for r in rows if r.get("pid")}
    hunter_pids = {
        pid for pid, row in by_pid.items()
        if hunter_command(row.get("cmd", ""))
    }
    if not hunter_pids:
        return []
    descendants = set(hunter_pids)
    changed = True
    while changed:
        changed = False
        for pid, row in by_pid.items():
            if pid in descendants:
                continue
            if int(row.get("ppid", 0) or 0) in descendants:
                descendants.add(pid)
                changed = True
    work_re = re.compile(r"(?:\bappleworm-mem\s+yield-plan\s+execute\b|\bscripts/bounded-command\.sh\b|\bappleworm-mem\s+diff\b|(?:^|/)ipsw\b|\bcodex\b.*\bexec\b|\bclaude\b)", re.I)
    active = []
    for pid in sorted(descendants - hunter_pids):
        row = by_pid.get(pid, {})
        cmd = str(row.get("cmd", ""))
        if not work_re.search(cmd) or proc_match_noise(cmd):
            continue
        if int(row.get("age", 0) or 0) > HUNTER_ACTIVE_WORK_MAX_SEC:
            continue
        active.append(row)
    return active


def stale_hunter_codex_children():
    rows = process_table()
    by_pid = {r["pid"]: r for r in rows}
    stale = []
    seen = set()

    def consider(r, source):
        pid = r.get("pid")
        if not pid or pid in seen:
            return
        live = by_pid.get(pid)
        if source == "state":
            if not live:
                if not pid_alive(pid):
                    return
            else:
                r = live
        cmd = str(r.get("cmd", ""))
        if "codex" not in cmd or " exec " not in (" " + cmd + " "):
            return
        parent = by_pid.get(r.get("ppid"), {})
        if source == "ps" and not hunter_command(parent.get("cmd", "")):
            return
        if int(r.get("age", 0)) <= CODEX_CHILD_MAX_SEC:
            return
        seen.add(pid)
        item = dict(r)
        item["source"] = source
        stale.append(item)

    for r in state_codex_candidates():
        consider(r, "state")
    for r in rows:
        consider(r, "ps")
    return stale


def kill_process_group(pgid):
    try:
        pgid = int(pgid)
    except Exception:
        return False
    if pgid <= 0 or pgid == os.getpgrp():
        return False
    sent = False
    try:
        os.kill(-pgid, 15)
        sent = True
        time.sleep(2)
    except Exception:
        pass
    try:
        os.kill(-pgid, 9)
        return True
    except Exception:
        return sent


def method_campaigns():
    return [
        ("webkit-fuzzilli", "WebKit/JSC RCE (S-tier $250k+)", "coverage-guided Fuzzilli on mapped JSC leaf", r"FuzzilliCli", "gui/%d/com.appleworm.fuzzilli" % os.getuid()),
        ("parser-jackalope", "closed 0-click parsers: ImageIO/fonts/codecs/BlastDoor (A/S-tier)", "binary-coverage-guided fuzzer on mapped parser leaf", r"(jackalope/build/fuzzer|jackalope-m2/fuzzer|TinyInst|afl-fuzz.* -O)", "gui/%d/com.appleworm.jackalope" % os.getuid()),
    ]


def method_quarantine_state(st):
    q = st.get("unmapped_method_quarantine")
    if not isinstance(q, dict):
        q = {}
        st["unmapped_method_quarantine"] = q
    return q


def stop_unmapped_method_processes(key, matches, actions):
    if not matches:
        return "no matching process row; launchd may still be starting or draining"
    if not UNMAPPED_METHOD_AUTOSTOP:
        return "autostop disabled"
    stopped, seen = [], set()
    for row in matches[:8]:
        try:
            pgid = int(row.get("pgid", 0) or 0)
            pid = int(row.get("pid", 0) or 0)
        except Exception:
            continue
        if pgid > 0 and pgid not in seen:
            seen.add(pgid)
            if kill_process_group(pgid):
                stopped.append("pgid=%d" % pgid)
        elif pid > 0:
            try:
                os.kill(pid, signal.SIGTERM)
                stopped.append("pid=%d" % pid)
            except Exception:
                pass
    if stopped:
        detail = "sent stop to %s" % ",".join(stopped[:6])
        actions.append("quarantined unmapped %s: %s" % (key, detail))
        return detail
    return "matched process rows but stop signal failed"


def method_health_rows(active, st, actions, process_matcher=proc_matches_re, launchd_checker=launchd_running):
    rows = []
    q = method_quarantine_state(st)
    t = now()
    for key, tgt, method, procpat, launchd_label in method_campaigns():
        matches = process_matcher(procpat)
        process_live = bool(matches) or launchd_checker(launchd_label)
        marker_live = key in active
        if marker_live:
            q.pop(key, None)
        if process_live and not marker_live:
            stop_detail = stop_unmapped_method_processes(key, matches, actions)
            rec = q.get(key, {})
            q[key] = {
                "first_ts": int(rec.get("first_ts") or t),
                "last_ts": int(t),
                "target": tgt,
                "method": method,
                "pids": [int(r.get("pid", 0) or 0) for r in matches[:8]],
                "stop_detail": stop_detail,
            }
            rows.append((
                "CRIT",
                "method:" + key,
                "%s generic fuzzer is running without an active mapped-leaf marker; quarantine active; %s; required marker fields: mapped_leaf, seed_contract, coverage_target"
                % (tgt, stop_detail),
            ))
        elif process_live:
            rows.append(("OK", "method:" + key, "%s pursued via %s (ACTIVE mapped campaign)" % (tgt, method)))
        elif marker_live:
            rows.append(("WARN", "method:" + key, "%s has an active_methods marker but no live driver; refresh marker or restart only after confirming the mapped-leaf campaign" % tgt))
        else:
            rec = q.get(key)
            last = int((rec or {}).get("last_ts", 0) or 0)
            if rec and t - last <= UNMAPPED_METHOD_QUARANTINE_SEC:
                rows.append((
                    "WARN",
                    "method:" + key,
                    "%s unmapped fuzzer was observed %.0fm ago and is now stopped; keep quarantined until a mapped-leaf marker records diff/disasm leaf, structure-preserving seeds, and coverage target"
                    % (tgt, max(0, t - last) / 60.0),
                ))
            else:
                if rec:
                    q.pop(key, None)
                rows.append(("OK", "method:" + key, "%s fuzzer not running; no blind-fuzz gap. Start only for a leased mapped leaf with structure-preserving seeds and coverage target" % tgt))
    return rows


def mtime_age_min(path):
    try:
        return (now() - int(os.path.getmtime(path))) / 60.0
    except Exception:
        return 1e9


def disk_free_gb():
    out = sh("df -g /System/Volumes/Data | tail -1")
    parts = out.split()
    try:
        return int(parts[3])
    except Exception:
        return 999


def read_json_file(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return None


def atomic_write_json(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.%d.tmp" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def read_focus():
    data = read_json_file(FOCUS)
    if isinstance(data, dict):
        return str(data.get("focus") or "all").strip() or "all"
    return "all"


def write_focus(value, reason):
    payload = {
        "focus": str(value or "all").strip() or "all",
        "reason": str(reason or "").strip(),
        "updated_unix": now(),
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
        "version": 1,
    }
    # Single source of truth: append through the Go hunt-log contract and re-project read-models.
    try:
        append_hunt_log_go("focus/rotate", payload, ["focus", "agent_status"])
    except Exception as e:
        # Fallback: direct write so readers never break.
        stderr = getattr(e, "stderr", b"")
        detail = stderr.decode("utf-8", errors="replace") if isinstance(stderr, bytes) else str(e)
        log("write_focus Go hunt-log append failed: %s" % detail)
        atomic_write_json(FOCUS, payload)


def active_method_entries():
    data = read_json_file(ACTIVE_METHODS)
    if isinstance(data, dict):
        entries = data.get("entries") or []
    elif isinstance(data, list):
        entries = data
    else:
        return []
    return [e for e in entries if isinstance(e, dict)]


def write_active_method_entries(entries):
    if entries:
        atomic_write_json(ACTIVE_METHODS, {
            "version": 1,
            "updated_unix": now(),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
            "entries": entries,
        })
    else:
        try:
            os.remove(ACTIVE_METHODS)
        except FileNotFoundError:
            pass


def self_audit_summary_text():
    data = read_json_file(SUMMARY)
    if not isinstance(data, dict):
        return None
    text = str(data.get("summary_text") or "").strip()
    if text:
        return text
    lines = []
    head = str(data.get("head") or "").strip()
    if head:
        lines.append(head)
    for row in data.get("findings") or []:
        if not isinstance(row, dict):
            continue
        level = str(row.get("level") or "").upper().strip()
        key = str(row.get("key") or "").strip()
        detail = str(row.get("detail") or "").strip()
        if level and level != "OK" and key:
            lines.append("%s:%s %s" % (level, key, detail))
    actions = [str(a).strip() for a in (data.get("actions") or []) if str(a).strip()]
    if actions:
        lines.append("self-audit actions: " + "; ".join(actions))
    return "\n".join(lines) if lines else None


def jackalope_campaign_retired(campaign_id=None):
    # A campaign retired by the coverage-SLO watchdog or an operator is intentionally NOT fuzzed;
    # honor spec retired:true AND a work_dir/RETIRED.txt (same signal jackalope_watchdog.py +
    # run-afl-frida-parser.sh use) so self-audit stops warning + auto-restaging it.
    campaign_id = campaign_id or JACKALOPE_CAMPAIGN_ID
    spec = read_json_file(os.path.join(ROOT, "config", "campaigns", "%s.json" % campaign_id))
    if isinstance(spec, dict):
        if spec.get("retired"):
            return True
        wd = os.path.join(ROOT, spec.get("work_dir", ""))
        if spec.get("work_dir") and os.path.isfile(os.path.join(wd, "RETIRED.txt")):
            return True
    return False


def managed_campaign_health(campaign_id=None):
    campaign_id = campaign_id or JACKALOPE_CAMPAIGN_ID
    spec_path = os.path.join(ROOT, "config", "campaigns", "%s.json" % campaign_id)
    spec = read_json_file(spec_path)
    if not spec:
        return ("WARN", "jackalope-managed", "managed campaign spec missing: %s" % spec_path, True)
    if jackalope_campaign_retired(campaign_id):
        return ("OK", "jackalope-managed", "%s retired; intentionally not fuzzing (coverage-SLO/operator), no restage" % campaign_id, False)
    steering = spec.get("steering") if isinstance(spec, dict) else {}
    required_steering = [
        "framework",
        "target_symbols",
        "reach_evidence",
        "runtime_reach",
        "mutation_fields",
        "mutation_scope",
    ]
    steering_missing = [k for k in required_steering if not steering.get(k)]
    steering_flags = [
        k for k in ("coverage_guided", "structure_preserving", "disasm_anchored")
        if steering.get(k) is not True
    ]
    if steering_missing or steering_flags:
        return (
            "WARN",
            "jackalope-managed",
            "%s campaign missing enforced steering metadata: missing=%s false=%s"
            % (campaign_id, ",".join(steering_missing or ["none"]), ",".join(steering_flags or ["none"])),
            True,
        )
    llm = spec.get("llm_disasm_steering") if isinstance(spec, dict) else {}
    llm_lists = ("disassembly_sources", "target_functions", "mutation_hypotheses", "coverage_objectives", "stop_or_rotate", "refresh_triggers")
    model_policy = llm.get("model_policy") if isinstance(llm, dict) else {}
    llm_missing = []
    if not isinstance(llm, dict) or llm.get("required") is not True:
        llm_missing.append("required")
    else:
        for key in ("analysis_artifact", "llm_role", "input_grammar"):
            if not llm.get(key):
                llm_missing.append(key)
        for key in llm_lists:
            if not any(isinstance(v, str) and v.strip() for v in llm.get(key, [])):
                llm_missing.append(key)
        for key in ("planning", "monitoring", "refresh"):
            phase = model_policy.get(key) if isinstance(model_policy, dict) else None
            if not isinstance(phase, dict):
                llm_missing.append("model_policy.%s" % key)
                continue
            for field in ("profile", "purpose"):
                if not phase.get(field):
                    llm_missing.append("model_policy.%s.%s" % (key, field))
        challenge = llm.get("decision_challenge") if isinstance(llm, dict) else {}
        if not isinstance(challenge, dict) or challenge.get("required") is not True:
            llm_missing.append("decision_challenge.required")
        else:
            if not challenge.get("reviewer_profile"):
                llm_missing.append("decision_challenge.reviewer_profile")
            for key in ("challenged_decisions", "evidence_required", "push_triggers", "rejection_rules", "escalation_actions"):
                if not any(isinstance(v, str) and v.strip() for v in challenge.get(key, [])):
                    llm_missing.append("decision_challenge.%s" % key)
    if llm_missing:
        return (
            "WARN",
            "jackalope-managed",
            "%s campaign missing LLM/disasm fuzz steering: %s" % (campaign_id, ",".join(llm_missing)),
            True,
        )
    tiers = spec.get("tier_policy", {})
    if "micro" not in tiers:
        return ("WARN", "jackalope-managed", "%s campaign missing micro tier before sustained fuzzing" % campaign_id, True)

    work_dir = os.path.join(ROOT, spec.get("work_dir", ""))
    harness = os.path.join(ROOT, spec.get("harness", os.path.join(spec.get("work_dir", ""), "harness")))
    seeds_dir = os.path.join(ROOT, spec.get("seeds_dir", os.path.join(spec.get("work_dir", ""), "seeds")))
    structure = os.path.join(work_dir, "STRUCTURE.md")
    state_path = os.path.join(work_dir, ".campaign-state.json")
    missing = []
    if not os.path.isdir(work_dir):
        missing.append("work_dir")
    if not os.path.isfile(structure):
        missing.append("STRUCTURE.md")
    if not os.path.isfile(harness) or not os.access(harness, os.X_OK):
        missing.append("harness")
    seed_count = 0
    if os.path.isdir(seeds_dir):
        for root, _, names in os.walk(seeds_dir):
            for name in names:
                p = os.path.join(root, name)
                try:
                    if os.path.getsize(p) > 0:
                        seed_count += 1
                except OSError:
                    pass
    if seed_count <= 0:
        missing.append("seeds")
    if missing:
        return (
            "WARN",
            "jackalope-managed",
            "%s scratch incomplete (%s); self-audit can restage from tracked campaign assets"
            % (campaign_id, ", ".join(missing)),
            True,
        )
    state_age = mtime_age_min(state_path)
    if state_age > 24 * 60:
        return (
            "WARN",
            "jackalope-managed",
            "%s staged but state is %.0fh old; smoke restage before trusting sustained fuzzing"
            % (campaign_id, state_age / 60.0),
            True,
        )
    return (
        "OK",
        "jackalope-managed",
        "%s staged: harness=%s seeds=%d work=%s" % (campaign_id, harness, seed_count, work_dir),
        False,
    )


def resource_guard_health():
    st = read_json_file(RESOURCE_GUARD_STATE)
    if not st:
        return ("OK", "resource-guard", "no resource guard trip recorded")
    age_min = (now() - int(st.get("ts", 0) or 0)) / 60.0
    violations = st.get("violations") or []
    detail = "disk=%.1fGB mem=%.1fGB load/core=%.2f path=%.1fGB tree_rss=%.2fGB action=%s age=%.0fm" % (
        float(st.get("free_disk_gb", 0) or 0),
        float(st.get("free_memory_gb", 0) or 0),
        float(st.get("load_per_core", 0) or 0),
        float(st.get("path_gb", 0) or 0),
        float(st.get("process_tree_rss_gb", 0) or 0),
        st.get("action", "?"),
        age_min,
    )
    if st.get("action") == "cooldown":
        until = int(st.get("cooldown_until", 0) or 0)
        return ("WARN", "resource-guard", "resource cooldown active until %s: %s" % (until, "; ".join(violations)))
    if st.get("action") == "terminate":
        return ("CRIT", "resource-guard", "terminated sustained fuzzing: %s (%s)" % ("; ".join(violations), detail))
    if violations and age_min <= 60:
        return ("WARN", "resource-guard", "host pressure: %s (%s)" % ("; ".join(violations), detail))
    return ("OK", "resource-guard", detail)


def managed_campaign_active(spec):
    label = spec.get("launchd_label") or JACKALOPE_LABEL
    if label and launchd_running("gui/%d/%s" % (os.getuid(), label)):
        return True
    out_dir = os.path.join(ROOT, spec.get("out_dir", ""))
    if not out_dir:
        return False
    if not self_audit_ps_probes_enabled():
        return False
    out = bounded_command_output(["ps", "-axo", "command="], timeout=SELF_AUDIT_PROCESS_SCAN_TIMEOUT)
    if not out:
        return False
    return any("afl-fuzz" in line and out_dir in line for line in out.splitlines())


def latest_campaign_metric(campaign_id, method):
    labels = {campaign_id}
    if method:
        labels.add(method)
    try:
        rows = []
        with open(CAMPAIGN_METRICS) as f:
            for line in f:
                if line.strip():
                    rows.append(line)
                    if len(rows) > 300:
                        rows.pop(0)
    except Exception:
        return None
    for line in reversed(rows):
        try:
            row = json.loads(line)
        except Exception:
            continue
        if row.get("label") in labels:
            return row
    return None


def campaign_metrics_health(campaign_id, spec, active):
    row = latest_campaign_metric(campaign_id, spec.get("method"))
    if not row:
        level = "WARN" if active else "OK"
        return (level, "campaign-metrics", "%s has no resource metric row yet" % campaign_id)
    age_sec = max(0, now() - int(row.get("ts", 0) or 0))
    detail = (
        "%s metrics age=%.0fm disk=%.1fGB mem=%.1fGB load/core=%.2f path=%.1fGB tree_rss=%.2fGB action=%s"
        % (
            campaign_id,
            age_sec / 60.0,
            float(row.get("free_disk_gb", 0) or 0),
            float(row.get("free_memory_gb", 0) or 0),
            float(row.get("load_per_core", 0) or 0),
            float(row.get("path_gb", 0) or 0),
            float(row.get("process_tree_rss_gb", 0) or 0),
            row.get("action", "?"),
        )
    )
    if active and age_sec > CAMPAIGN_METRICS_MAX_AGE_SEC:
        return ("WARN", "campaign-metrics", detail + " (stale while campaign active)")
    return ("OK", "campaign-metrics", detail)


def campaign_hygiene_process_active(campaign_id):
    pattern = r"campaign-hygiene\.py.*\b%s\b" % re.escape(campaign_id)
    return proc_running_re(pattern)


def schedule_campaign_hygiene(campaign_id, st):
    log_path = os.path.join(ROOT, "logs", "campaign-hygiene.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)
    with open(log_path, "a") as logf:
        proc = subprocess.Popen(
            [
                "/usr/bin/nice",
                "-n",
                "15",
                "python3",
                CAMPAIGN_HYGIENE,
                campaign_id,
                "--root",
                ROOT,
                "--archive",
                "--compact",
                "--json",
            ],
            cwd=ROOT,
            stdout=logf,
            stderr=logf,
            start_new_session=True,
        )
    st["campaign_hygiene_last_schedule_ts"] = now()
    st["campaign_hygiene_last_pid"] = proc.pid
    return proc.pid


def campaign_hygiene_health(campaign_id, spec, active, st, actions):
    if not os.path.exists(CAMPAIGN_HYGIENE):
        return ("WARN", "campaign-hygiene", "campaign hygiene tool missing")
    proc = subprocess.run(
        ["python3", CAMPAIGN_HYGIENE, campaign_id, "--root", ROOT, "--json"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return ("WARN", "campaign-hygiene", "status failed: %s" % (detail[-300:] or "no output"))
    try:
        result = json.loads(proc.stdout)
    except Exception:
        return ("WARN", "campaign-hygiene", "status returned invalid json")
    caps = result.get("caps") or {}
    detail = (
        "queue=%d/%.2fGB cap=%d/%.1fGB out=%.2f/%.1fGB active=%s"
        % (
            int(result.get("queue_files", 0) or 0),
            float(result.get("queue_gb", 0) or 0),
            int(caps.get("max_queue_files", 0) or 0),
            float(caps.get("max_queue_gb", 0) or 0),
            float(result.get("out_gb", 0) or 0),
            float(caps.get("max_out_gb", 0) or 0),
            bool(result.get("active")),
        )
    )
    if not result.get("over_cap"):
        return ("OK", "campaign-hygiene", detail)
    if active or result.get("active"):
        return ("WARN", "campaign-hygiene", detail + " over cap; live AFL queue preserved, compaction delayed")
    if campaign_hygiene_process_active(campaign_id):
        return ("WARN", "campaign-hygiene", detail + " over cap; hygiene already running")
    last = int(st.get("campaign_hygiene_last_schedule_ts", 0) or 0)
    if now() - last < CAMPAIGN_HYGIENE_COOLDOWN_SEC:
        return ("WARN", "campaign-hygiene", detail + " over cap; schedule cooldown active")
    try:
        pid = schedule_campaign_hygiene(campaign_id, st)
        actions.append("scheduled campaign hygiene %s pid=%s" % (campaign_id, pid))
        return ("WARN", "campaign-hygiene", detail + " over cap; scheduled low-priority archive+compact")
    except Exception as e:
        return ("WARN", "campaign-hygiene", detail + " over cap; schedule failed: %s" % e)


def compact_stage_campaign_output(proc):
    detail = ((proc.stdout if proc else "") or (proc.stderr if proc else "") or "").strip()
    if not detail and proc:
        detail = "stage-campaign failed rc=%d" % proc.returncode
    if "Traceback (most recent call last)" in detail:
        last = detail.rsplit("\n", 1)[-1] if "\n" in detail else detail
        detail = "stage-campaign traceback: %s" % last[-220:]
    detail = re.sub(r"\s+", " ", detail)
    if len(detail) > 260:
        detail = detail[:260] + "..."
    return detail


def restage_managed_jackalope(tier="micro"):
    if not os.path.exists(JACKALOPE_STAGE):
        return False, "stage-campaign.py missing"
    attempts = 2 if tier == "micro" else 1
    failures = []
    proc = None
    for attempt in range(attempts):
        proc = subprocess.run(
            ["python3", JACKALOPE_STAGE, JACKALOPE_CAMPAIGN_ID, "--tier", tier, "--reuse"],
            capture_output=True, text=True, timeout=240,
        )
        if proc.returncode == 0:
            break
        failures.append(compact_stage_campaign_output(proc))
        if attempt + 1 < attempts:
            time.sleep(5)
    detail = compact_stage_campaign_output(proc)
    if proc.returncode != 0:
        return False, failures[-1] if failures else detail
    if failures:
        detail = "%s after retry; first failure: %s" % (detail or "restaged", failures[0])
        if len(detail) > 260:
            detail = detail[:260] + "..."
    label = "gui/%d/%s" % (os.getuid(), JACKALOPE_LABEL)
    subprocess.run(["launchctl", "kickstart", "-k", label], capture_output=True, text=True, timeout=15)
    return True, detail or "restaged"


def pid_alive(pid):
    try:
        os.kill(int(pid), 0)
        return True
    except PermissionError:
        return True
    except Exception:
        return False


def pid_command(pid):
    try:
        proc = subprocess.run(["ps", "-p", str(int(pid)), "-o", "command="],
                              capture_output=True, text=True, timeout=3)
        if proc.returncode != 0:
            return None
        return proc.stdout.strip()
    except Exception:
        return None


def local_appleworm_disabled():
    return os.path.exists(LOCAL_DISABLED)


def filter_local_disabled_doctor_failures(doc_rc, doc_fails, locally_disabled):
    if not locally_disabled:
        return doc_rc, doc_fails, []
    ignored = [line for line in doc_fails if "Tart VM health" in line]
    if not ignored:
        return doc_rc, doc_fails, []
    kept = [line for line in doc_fails if "Tart VM health" not in line]
    if doc_rc != 0 and not kept:
        doc_rc = 0
    return doc_rc, kept, ignored


def marker_pid_matches(key, command):
    if command is None:
        # In managed sandboxes, ps/process-table reads can be denied even when
        # kill(pid, 0) proves the fresh marker's process is alive.
        return True
    if not command:
        return False
    if key == "parser-jackalope":
        return re.search(r"(run-afl-frida-parser|afl-fuzz|jackalope|TinyInst)", command, re.I) is not None
    if key == "webkit-fuzzilli":
        return re.search(r"(FuzzilliCli|fuzzilli)", command, re.I) is not None
    return key in command


def method_marker_contract_ok(key, record):
    if key not in ("parser-jackalope", "webkit-fuzzilli"):
        return True
    required = ("mapped_leaf", "seed_contract", "coverage_target")
    return all(str(record.get(k) or "").strip().lower() not in ("", "unknown", "none", "n/a", "-") for k in required)


def active_method_keys():
    """Return fresh active method markers.

    data/active_methods.json contains:
      {"version":1,"entries":[{"method":"parser-jackalope","ts":...,"pid":...,
       "mapped_leaf":"...","seed_contract":"...","coverage_target":"..."}]}
    """
    active, stale, fresh_entries = set(), [], []
    for record in active_method_entries():
        key = str(record.get("method") or record.get("key") or "").strip()
        if not key:
            continue
        try:
            ts = int(record.get("ts") or record.get("updated_unix") or 0)
        except Exception:
            ts = 0
        try:
            pid = int(record.get("pid") or 0)
        except Exception:
            pid = 0
        fresh = ts > 0 and now() - ts <= ACTIVE_METHOD_TTL_SEC
        live_pid = pid > 0 and pid_alive(pid) and marker_pid_matches(key, pid_command(pid))
        contract_ok = method_marker_contract_ok(key, record)
        if fresh and live_pid and contract_ok:
            active.add(key)
            fresh_entries.append(record)
        else:
            stale.append(key)
    if stale:
        try:
            write_active_method_entries(fresh_entries)
        except Exception:
            pass
    return active, stale


def last_re_int(text, pattern):
    vals = re.findall(pattern, text, re.I)
    if not vals:
        return None
    try:
        return int(vals[-1])
    except Exception:
        return None


def last_re_float(text, pattern):
    vals = re.findall(pattern, text, re.I)
    if not vals:
        return None
    try:
        return float(vals[-1])
    except Exception:
        return None


def _afl_fuzzer_stats():
    # The active parser-coverage driver is now AFL++ (`afl-fuzz -O`), whose progress lives
    # in <out>/default/fuzzer_stats (execs_done / execs_per_sec), NOT the legacy Jackalope
    # log format below. Read the active campaign's fuzzer_stats so the progress check sees
    # the real 2M+ execs instead of a stale "Total execs: 1" and false-alarms "not progressing".
    import glob
    paths = []
    for record in active_method_entries():
        out = str(record.get("out") or "").strip()
        if out:
            paths.append(os.path.join(out, "default", "fuzzer_stats"))
    paths += sorted(glob.glob(os.path.join(ROOT, "work", "coverage-fuzz", "*", "out", "default", "fuzzer_stats")))
    for p in paths:
        kv = {}
        try:
            for line in open(p):
                k, sep, v = line.partition(":")
                if sep:
                    kv[k.strip()] = v.strip()
        except OSError:
            continue
        if "execs_done" in kv:
            try:
                return {
                    "execs": int(kv.get("execs_done", 0)),
                    "execs_s": float(kv.get("execs_per_sec", 0) or 0),
                    "hangs": int(kv.get("saved_hangs", 0) or 0),
                    "unique": int(kv.get("saved_crashes", 0) or 0),
                    "log_age_min": mtime_age_min(p),
                }
            except ValueError:
                continue
    return None


def jackalope_stats():
    afl = _afl_fuzzer_stats()
    if afl:
        return afl
    try:
        with open(JACKALOPE_LOG, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - 128 * 1024), os.SEEK_SET)
            text = f.read().decode("utf-8", "replace")
    except Exception:
        return {}
    return {
        "execs": last_re_int(text, r"Total execs:\s*(\d+)"),
        "execs_s": last_re_float(text, r"Execs/s:\s*([0-9.]+)"),
        "hangs": last_re_int(text, r"Hangs:\s*(\d+)"),
        "unique": last_re_int(text, r"Unique samples:\s*(\d+)"),
        "log_age_min": mtime_age_min(JACKALOPE_LOG),
    }


def normalize_probe_branch(local_branch):
    """Return the branch the autonomous line is always pushed to, regardless of which
    work branch the local checkout happens to be parked on.

    The relay and the deploy both push HEAD:main, so main is the only durable line. The
    local tree may be checked out to any branch name -- a name that has no matching ref on
    GitHub. Probing by that raw name fails every cycle (`git fetch +branch:audit_ref` FAIL,
    then `rev-list --count origin/<branch>..HEAD` silently resolves to "") and masks the real
    divergence: "branch %s could not be refreshed" while main sits N commits ahead.
    (2026-10-27: research-webkit-CVE-2026-86922 masked a 3-commit divergence on main.)
    """
    return "main"


def classify_push_health(url, rem, branch, reach, fetch, unpushed, probe, relay_synced=False, dirty=False, push_dry_run="SKIP", push_grace_sec=0, unpushed_age_sec=None, local_disabled=False):
    if not (url or "").startswith("git@github.com:"):
        if local_disabled:
            return ("OK", "push", "local disabled checkout origin is non-authoritative (%s); M2 runtime origin is authoritative for autonomous pushes" % (url or rem))
        return ("WARN", "push", "M2 origin is not GitHub SSH (%s); set origin to git@github.com:hazcod/appleworm.git so autonomous pushes use the deploy key" % (url or rem))
    if relay_synced and not dirty and (reach != "OK" or fetch != "OK"):
        return ("OK", "push", "relay-managed: remote %s is not directly syncable on this host, but HEAD matches appleworm-audit/%s and tracked tree is clean" % (url or rem, branch))
    if reach != "OK":
        if dirty:
            return ("WARN", "push", "M2 cannot read/push remote %s and tracked tree has unrelayed local edits; relay push/deploy required before autonomous changes fork" % (url or rem))
        return ("WARN", "push", "M2 cannot read/push remote %s (broken SSH key or missing private-repo HTTPS auth); relay push/deploy required, and any autonomous M2-only commits could fork" % (url or rem))
    if fetch != "OK":
        return ("WARN", "push", "remote readable but branch %s could not be refreshed from %s; divergence check may be stale" % (branch, probe))
    if unpushed.isdigit() and int(unpushed) > 0:
        if str(push_dry_run).startswith("RELAY_"):
            return ("WARN", "push", "%s commit(s) unpushed to GitHub %s; self-audit auto-relay failed (%s). Inspect logs/appleworm-git-push-relay.log and manually reconcile without rebase/force-push" % (unpushed, branch, push_dry_run))
        if push_grace_sec > 0 and (unpushed_age_sec is None or unpushed_age_sec < push_grace_sec):
            age = 0 if unpushed_age_sec is None else max(0, int(unpushed_age_sec))
            return ("OK", "push", "%s commit(s) unpushed to GitHub %s for %ds/%ds grace; waiting before alerting" % (unpushed, branch, age, push_grace_sec))
        if push_dry_run == "OK":
            return ("WARN", "push", "%s commit(s) ready to push to GitHub %s (dry-run OK); push origin HEAD:%s or relay deploy now" % (unpushed, branch, branch))
        if push_dry_run == "FAIL":
            return ("WARN", "push", "%s commit(s) unpushed to GitHub %s and dry-run push failed; fix remote write auth or relay deploy so M2-only changes do not fork silently" % (unpushed, branch))
        return ("WARN", "push", "%s commit(s) unpushed to GitHub %s; run git push --dry-run to distinguish push lag from write-auth failure" % (unpushed, branch))
    return ("OK", "push", "GitHub SSH read/sync OK and 0 unpushed (%s)" % (url or rem))


_CODEGEN_PHANTOM_GUARD_FILE = os.path.join(
    "internal", "huntstrategy", "learning", "false_positives.go")
_CODEGEN_PHANTOM_GUARD_NEEDLE = (
    "compiler-codegen-phantom killed-fp requires a binary:function location")


def _codegen_phantom_guard_epoch():
    # The data-layer guard in false_positives.go (RecordFalsePositiveClassified)
    # is the single chokepoint every killed-fp writer passes through; once it
    # exists it is structurally impossible to append an unanchored
    # compiler-codegen-phantom row. Derive whether that guard is present in
    # source and when it landed (from git, pickaxe on the guard string) so the
    # health check can tell a pre-guard legacy backlog (producer already fixed,
    # drains on its own) apart from a post-guard unanchored row (a writer
    # bypassing the chokepoint). Nothing is hardcoded. Returns
    # (guard_present, guard_epoch_or_None).
    src = os.path.join(ROOT, _CODEGEN_PHANTOM_GUARD_FILE)
    try:
        with open(src, "r", encoding="utf-8", errors="replace") as f:
            present = _CODEGEN_PHANTOM_GUARD_NEEDLE in f.read()
    except Exception:
        return (False, None)
    if not present:
        return (False, None)
    try:
        out = subprocess.run(
            ["git", "-C", ROOT, "log", "-1", "--format=%ct",
             "-S", _CODEGEN_PHANTOM_GUARD_NEEDLE, "--", _CODEGEN_PHANTOM_GUARD_FILE],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20,
        ).stdout.decode("utf-8", "replace").strip()
        return (True, float(out)) if out else (True, None)
    except Exception:
        return (True, None)


HOST_CENSUS_WARN_WASTE_BYTES = 20 * 1024 ** 3     # unreclaimed APPLEWORM-owned waste that turns the census WARN
HOST_CENSUS_BLOCKED_MIN_BYTES = 256 * 1024 ** 2   # a failed / needs-privilege action below this is noise
HOST_CENSUS_STALE_MIN_S = 2 * 3600
HOST_CENSUS_ACTED = ("reclaimed", "quarantined", "purged", "removed", "gzipped", "released")


def check_host_disk_census(root=None, now_unix=None, snapshot_path=None, free_gb=None):
    """Surface scripts/host_reaper.py's typed disk census (data/host_disk_census.json). The reaper ACTS on APPLEWORM-owned
    waste; this makes the overseer see what it could not or may not do. WARN when any holds:
      * unreclaimed APPLEWORM-owned waste >= HOST_CENSUS_WARN_WASTE_BYTES (rows carry a producer-set `pending` flag: the kill
        switch holds the reaper back, or an action failed / needs privilege),
      * an action ended needs-privilege / failed on a non-trivial path,
      * a Tart guest is claim-idle: a non-terminal package pins it but nothing has used it past the idle threshold. The
        guest is never released; the claim is routed like check_shipping_blockers routes a held package, so the
        package's VM step runs instead of the guest idling,
      * free space is below the stage floor even after reclaim (a real shortage),
      * the snapshot is stale (the census stopped publishing).
    Trash, ledger bloat, live logs, the IPSW cache, per-VM rows and irreversible-keep are INFO, never WARN."""
    snap = read_json_file(snapshot_path or os.path.join(root or ROOT, "data", "host_disk_census.json"))
    if not isinstance(snap, dict) or not isinstance(snap.get("rows"), list):
        return ("OK", "host-disk-census", "no census snapshot yet (host-reaper has not completed a pass)", "")
    gib = 1024.0 ** 3
    rows = [r for r in snap["rows"] if isinstance(r, dict)]
    by_class = (snap.get("totals") or {}).get("by_class") or {}
    waste = int((snap.get("totals") or {}).get("waste_pending_bytes") or 0)
    blocked = [r for r in rows if r.get("outcome") in ("needs-privilege", "failed", "blocked-backoff")
               and int(r.get("bytes") or 0) >= HOST_CENSUS_BLOCKED_MIN_BYTES]
    claims = [(r, c) for r in rows if r.get("outcome") == "claim-idle" for c in r.get("claims") or [] if isinstance(c, dict)]
    floor = float(snap.get("floor_gb") or 0)
    free = float(free_gb if free_gb is not None else disk_free_gb())
    age = int(now_unix if now_unix is not None else now()) - int(snap.get("generated_unix") or 0)
    stale_after = max(3 * int(snap.get("interval_s") or 900), HOST_CENSUS_STALE_MIN_S)

    def brief(r):
        return "%s %s %.1fGB [%s]" % (r.get("reclaim_class"), r.get("path"),
                                     int(r.get("reclaim_bytes") or r.get("bytes") or 0) / gib, r.get("outcome"))

    parts = ["free %dGB (stage floor %dGB)" % (free, floor), "unreclaimed APPLEWORM-owned waste %.1fGB" % (waste / gib)]
    acted = sorted((r for r in rows if r.get("outcome") in HOST_CENSUS_ACTED), key=lambda r: -int(r.get("reclaim_bytes") or 0))
    if acted:
        parts.append("acted: " + "; ".join(brief(r) for r in acted[:3]))
    # The Trash holds the operator's own deleted items: the label must forbid deletion outright, because this WARN line reaches
    # the overseer model next to "free < floor" and an unlabeled size reads as an invitation to empty it.
    info_label = {"trash-pending": "trash-pending(operator-owned; APPLEWORM must never delete or empty)"}
    info = ["%s %.1fGB" % (info_label.get(c, c), int((by_class.get(c) or {}).get("bytes") or 0) / gib)
            for c in ("trash-pending", "ledger-bloat", "ipsw-cache") if (by_class.get(c) or {}).get("count")]
    if (by_class.get("tart-vm-in-trash") or {}).get("count"):
        info.append("tart-vm-in-trash x%d" % by_class["tart-vm-in-trash"]["count"])
    info += ["irreversible-keep %s(ipsw_cached=%s)" % (r.get("vm"), r.get("ipsw_cached")) for r in rows if r.get("outcome") == "irreversible-keep"]
    if info:
        parts.append("info: " + ", ".join(info))

    reasons, actions = [], []
    if waste >= HOST_CENSUS_WARN_WASTE_BYTES:
        top = sorted((r for r in rows if r.get("pending") is True), key=lambda r: -int(r.get("reclaim_bytes") or 0))[:3]
        reasons.append("%.1fGB APPLEWORM-owned waste unreclaimed: %s" % (waste / gib, "; ".join(brief(r) for r in top)))
        actions.append("the host-reaper left APPLEWORM-owned waste unreclaimed: would-act means its kill switch is set (APPLEWORM_HOST_RECLAIM=0 or "
                       "host_reaper.host_reclaim: off in config/lab-resources.yaml)")
    if blocked:
        reasons.append("%d reclaim action(s) blocked: %s" % (len(blocked), "; ".join(brief(r) for r in blocked[:3])))
        actions.append("clear the blocked reclaim action(s): needs-privilege => the path is root-owned and `sudo -n` is refused; "
                       "failed => read the host-reclaim lines in logs/host-reaper.log")
    for r, c in claims:
        cat = classify_shipping_blocker(c)
        pkg, step = c.get("package"), (c.get("next_action") or "no next_action recorded")[:100]
        reasons.append("%s pins idle Tart guest %s (%sh unused, blocker_class=%s, %s): %s" % (
            pkg, r.get("vm"), r.get("idle_hours"), c.get("blocker_class") or "none", cat, step))
        if cat in SHIPPING_BLOCKER_ACTIONABLE:
            actions.append("run the VM step for held package %s now so guest %s is used, not idled: %s" % (pkg, r.get("vm"), step))
        else:
            actions.append("held package %s (%s) cannot use guest %s until its blocker clears; clear it, or drop the base requirement from "
                           "its PACKAGE_STATUS so the guest can be released" % (pkg, cat, r.get("vm")))
    if floor > 0 and free < floor:
        reasons.append("free %dGB < stage floor %dGB after reclaim" % (free, floor))
        actions.append("free space is below the variant-stage floor with %.1fGB of APPLEWORM-owned waste pending; what remains is outside APPLEWORM "
                       "ownership (see info rows) or current-demand variant caches" % (waste / gib))
    if age > stale_after:
        phase_path = os.path.join(os.path.dirname(snapshot_path) if snapshot_path else os.path.join(root or ROOT, "data"), ".host_census.phase")
        try:
            with open(phase_path) as f:
                phase = f.read().strip() or "unknown"
        except OSError:
            phase = "none recorded (reaper predates the deadlined census child; it needs one root restart)"
        reasons.append("census snapshot is %dm old (limit %dm): the reaper census stopped publishing; last census phase: %s"
                       % (age // 60, stale_after // 60, phase))
        actions.append("read the `host census` / `census-run` rows in logs/host-reaper.log and data/host_reclaim.jsonl; if no phase is "
                       "recorded, the running reaper is still on pre-deadline source pinned by a hung census thread: "
                       "`sudo launchctl kickstart -k system/com.appleworm.host-reaper`")
    if reasons:
        return ("WARN", "host-disk-census", "; ".join(reasons) + " | " + "; ".join(parts), " ".join(actions))
    return ("OK", "host-disk-census", "; ".join(parts), "")


def check_shipping_blockers(root=None):
    """Census of held packages by typed blocker category, so the long no-SENT stall is legible and
    the autonomously-actionable subset gets routed instead of being lumped with operator/hardware
    gates and dead holds. WARN when >=1 held package is vm/code-actionable (name it + its
    next_action for the overseer to route), or when a held package has an unclassified blocker_class
    (a typing gap). OK with the full breakdown otherwise."""
    base = os.path.join(root or ROOT, "submissions")
    try:
        names = sorted(os.listdir(base))
    except Exception:
        return ("OK", "shipping-blockers", "no submissions dir", "")
    cats = {}
    actionable = []
    unclassified = []
    for name in names:
        pkg = os.path.join(base, name)
        if not os.path.isdir(pkg) or name == "quarantine":
            continue
        info = read_package_status_file(pkg)
        if not info or info.get("status") != "hold":
            continue
        cat = classify_shipping_blocker(info)
        cats[cat] = cats.get(cat, 0) + 1
        if cat in SHIPPING_BLOCKER_ACTIONABLE:
            actionable.append((name, info.get("blocker_class", ""), (info.get("next_action") or info.get("reason") or "")[:80]))
        elif cat == "unclassified":
            unclassified.append((name, info.get("blocker_class", "") or "(empty)"))
    held = sum(cats.values())
    if held == 0:
        return ("OK", "shipping-blockers", "no held packages", "")
    breakdown = " ".join("%s=%d" % (c, cats[c]) for c in sorted(cats))
    detail = "%d held: %s" % (held, breakdown)
    if actionable:
        names_s = "; ".join("%s[%s]" % (n, bc) for n, bc, _ in actionable[:4])
        return (
            "WARN", "shipping-blockers",
            "%s; %d autonomously-actionable (route to hunter): %s" % (detail, len(actionable), names_s),
            "route the %d vm/code-actionable held package(s) to a verify-vm/package-repair run: %s" % (
                len(actionable), "; ".join("%s -> %s" % (n, na) for n, _, na in actionable[:4])),
        )
    if unclassified:
        us = "; ".join("%s[bc=%s]" % (n, bc) for n, bc in unclassified[:4])
        return (
            "WARN", "shipping-blockers",
            "%s; %d held with UNCLASSIFIED blocker_class (typing gap): %s" % (detail, len(unclassified), us),
            "set a typed blocker_class on each unclassified held package so the census can route it",
        )
    return ("OK", "shipping-blockers", "%s; none autonomously-actionable (all exploit-dev/operator/hardware/dead)" % detail, "")


def check_unstageable_base_sweep(root=None, timeout=90):
    """Self-heal packages whose typed required_base/build can never be staged on this host.

    Runs `appleworm-mem package-status -sweep-unstageable -json` REPORT-ONLY (-apply is held back until every deliberate hold is typed-justified; idempotent; the Go sweep
    owns every verdict from typed fields). WARN when it downgraded a package (surfacing the
    autonomous action once), when a requirement is justified by an advisory CVE and held for the
    seed's final transition (operator-gated), or when the sweep errored."""
    root = root or ROOT
    mem = os.environ.get("APPLEWORM_MEM_BIN") or os.path.join(root, "bin", "appleworm-mem")
    if not os.path.exists(mem):
        return ("OK", "unstageable-base-sweep", "appleworm-mem binary missing; sweep not run in this checkout", "")
    try:
        proc = subprocess.run([mem, "package-status", "-sweep-unstageable", "-json"],
                              cwd=root, capture_output=True, text=True, timeout=timeout)
    except Exception as e:
        return ("WARN", "unstageable-base-sweep", "sweep failed to run: %s" % e,
                "run './bin/appleworm-mem package-status -sweep-unstageable' and fix the error")
    try:
        data = json.loads((proc.stdout or "").strip().splitlines()[-1])
    except Exception:
        data = None
    if data is None or proc.returncode != 0:
        err = ((proc.stderr or proc.stdout or "").strip()[:240]) or "exit %d" % proc.returncode
        return ("WARN", "unstageable-base-sweep", "sweep errored: %s" % err,
                "run './bin/appleworm-mem package-status -sweep-unstageable' and fix the error")
    downgraded = data.get("downgraded") or []
    justified = data.get("justified") or []
    if downgraded:
        names = "; ".join("%s[%s]" % (os.path.basename(d.get("dir", "")), d.get("required_build", "")) for d in downgraded[:4])
        return ("WARN", "unstageable-base-sweep",
                "%d package(s) retargeted from an unstageable required build to the host-build SIP-on base: %s" % (len(downgraded), names),
                "verify-vm replay on the host-build SIP-on base is now the autonomous next action for: %s" % names)
    stranded = data.get("stranded") or []
    if stranded:
        names = "; ".join("%s[%s]" % (os.path.basename(d.get("dir", "")), d.get("required_build", "")) for d in stranded[:4])
        return ("WARN", "unstageable-base-sweep",
                "%d package(s) require a build no Tart base can be staged for on this host (report-only, not retargeted): %s" % (len(stranded), names),
                "operator: replay on the host-build SIP-on base or confirm the hold; ./bin/appleworm-mem package-status -sweep-unstageable -apply retargets unjustified ones")
    if justified:
        names = "; ".join("%s[%s]" % (os.path.basename(d.get("dir", "")), d.get("required_build", "")) for d in justified[:4])
        return ("WARN", "unstageable-base-sweep",
                "%d package(s) held on an advisory-justified required build the host cannot stage yet (needs-seed-final-transition): %s" % (len(justified), names),
                "operator-gated: wait for the enrolled seed to reach the fix build, then replay the proof on its SIP-on base")
    return ("OK", "unstageable-base-sweep", "no package requires a build that can never be staged on this host", "")


# A sent package with no recorded Apple verdict is a loop that never learned what Apple said. The Go doctor
# (cmd/appleworm-mem payoutLoopSyncThreshold) names `appleworm-mem verdict sync` at the same gap; keep the two equal.
PAYOUT_LOOP_SYNC_THRESHOLD = 3
PAYOUT_LOOP_PACKAGE_BASES = ("", "quarantine", "sent")  # the three bases the Go sent-state lookup spans
_PAYOUT_LOOP_OE_RE = re.compile(r"\bOE\d+\b", re.IGNORECASE)


def _payout_loop_ledger(path):
    """(ticket set, distinct recorded outcomes) from apple_verdicts.jsonl. An outcome is one ticket (or, for
    ticketless rows, one normalized surface), however many status-progression rows the append-only ledger holds;
    rows without a positive unix are dropped, matching the Go reader."""
    tickets, keys = set(), set()
    try:
        with open(path) as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(row, dict) or not isinstance(row.get("unix"), (int, float)) or row["unix"] <= 0:
                    continue
                ticket = str(row.get("ticket") or "").strip()
                keys.add(ticket or "surface:" + " ".join(str(row.get("surface") or "").lower().split()))
                if ticket:
                    tickets.add(ticket.upper())
    except OSError:
        return set(), 0
    return tickets, len(keys)


def check_payout_loop_open(root=None):
    """Typed `payout-loop-open` finding: how many sent packages have no recorded Apple verdict.

    Returns (level, key, detail, action, meta). WARN (never FAIL/CRIT) once the gap reaches
    PAYOUT_LOOP_SYNC_THRESHOLD; below it submissions are simply in flight. The count is a typed `meta` field, and
    the remediation names the command that closes the loop. Internal duplicates (status duplicate-sent, reason
    duplicate-*) are APPLEWORM bookkeeping for a package that is already counted, not separate Apple submissions.
    """
    root = root or ROOT
    base_dir = os.path.join(root, "submissions")
    tickets, recorded = _payout_loop_ledger(os.path.join(root, "data", "learning", "apple_verdicts.jsonl"))
    seen_tickets = set()
    sent_total = without = no_ticket = internal_dup = 0
    for sub in PAYOUT_LOOP_PACKAGE_BASES:
        base = os.path.join(base_dir, sub) if sub else base_dir
        try:
            names = sorted(os.listdir(base))
        except OSError:
            continue
        for name in names:
            pkg = os.path.join(base, name)
            if not os.path.isdir(pkg):
                continue
            try:
                with open(os.path.join(pkg, PACKAGE_STATUS_JSON_FILE)) as fh:
                    rec = json.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(rec, dict):
                continue
            status = canonical_package_status(rec.get("status", ""))
            if status not in ("sent", "duplicate-sent"):
                continue
            reason = str(rec.get("reason") or "").strip().lower()
            if status == "duplicate-sent" or reason.startswith("duplicate-"):
                internal_dup += 1
                continue
            ticket = ""
            for cand in (rec.get("apple_ticket"), rec.get("ticket")):
                m = _PAYOUT_LOOP_OE_RE.search(str(cand or ""))
                if m:
                    ticket = m.group(0).upper()
                    break
            if not ticket:
                ids = {m.upper() for m in _PAYOUT_LOOP_OE_RE.findall("%s\n%s" % (rec.get("note") or "", reason))}
                ticket = next(iter(ids)) if len(ids) == 1 else ""
            if ticket:
                if ticket in seen_tickets:
                    continue
                seen_tickets.add(ticket)
                sent_total += 1
                if ticket not in tickets:
                    without += 1
            else:
                sent_total += 1
                without += 1
                no_ticket += 1
    meta = {
        "sent_packages": sent_total,
        "sent_without_verdict": without,
        "sent_without_ticket": no_ticket,
        "verdicts_recorded": recorded,
        "internal_duplicates_excluded": internal_dup,
        "threshold": PAYOUT_LOOP_SYNC_THRESHOLD,
    }
    if without < PAYOUT_LOOP_SYNC_THRESHOLD:
        return ("OK", "payout-loop-open",
                "%d of %d sent package(s) have no recorded Apple verdict (below the %d-package threshold); %d verdict(s) recorded"
                % (without, sent_total, PAYOUT_LOOP_SYNC_THRESHOLD, recorded), "", meta)
    detail = ("%d of %d sent package(s) have no recorded Apple verdict (%d with no ticket on file); %d verdict(s) recorded"
              % (without, sent_total, no_ticket, recorded))
    action = ("payout loop open: %d sent package(s) have no recorded Apple verdict; run `appleworm-mem verdict sync -dry-run` then "
              "`appleworm-mem verdict sync` to ingest dispositions already in package notes, `appleworm-mem verdict record` for the rest" % without)
    return ("WARN", "payout-loop-open", detail, action, meta)


# Claude content/alignment refusals. Every completed hunter cycle emits a provider_call/completed event
# (hunt_events.jsonl, project provider_calls) carrying the TYPED fields provider, model, lead_key and
# failure_class; a Claude refusal is classified failure_class == "content-flag". Detection reads ONLY those
# typed fields, never refusal prose. A refusal is probabilistic, so the response (overseer) is a source request,
# not a backend pause and not a lead retirement. Threshold/window/min-sample are env-overridable.
CLAUDE_REFUSAL_RATE_THRESHOLD = float(os.environ.get("APPLEWORM_CLAUDE_REFUSAL_RATE_THRESHOLD", "0.15"))
CLAUDE_REFUSAL_WINDOW = int(os.environ.get("APPLEWORM_CLAUDE_REFUSAL_WINDOW", "20"))
CLAUDE_REFUSAL_MIN_SAMPLE = int(os.environ.get("APPLEWORM_CLAUDE_REFUSAL_MIN_SAMPLE", "8"))
CLAUDE_REFUSAL_FAILURE_CLASS = "content-flag"
CLAUDE_REFUSAL_PROVIDER = "claude"


CLAUDE_REFUSAL_TAIL_BYTES = 16 * 1024 * 1024  # same tail budget as HUNTER_CALLS_TAIL_BYTES


def check_claude_refusal_rate(root=None, events_path=None, max_bytes=CLAUDE_REFUSAL_TAIL_BYTES):
    """Typed `claude-refusal-spike` finding: share of the last CLAUDE_REFUSAL_WINDOW completed Claude hunter calls
    whose failure_class is content-flag. Returns (level, key, detail, action, meta). WARN when rate > threshold
    with >= CLAUDE_REFUSAL_MIN_SAMPLE calls. Default-open: an unreadable event log, or a window in which no call
    carries failure_class at all, is itself a WARN (the detector would otherwise be blind)."""
    key = "claude-refusal-spike"
    events_path = events_path or (os.path.join(root, "data", "hunt_events.jsonl") if root else HUNT_LOG)
    meta = {"threshold": CLAUDE_REFUSAL_RATE_THRESHOLD, "window": CLAUDE_REFUSAL_WINDOW,
            "min_sample": CLAUDE_REFUSAL_MIN_SAMPLE, "unparseable_lines": 0,
            "window_cycles": 0, "claude_content_flag": 0, "rate": None}
    if not os.path.isfile(events_path):
        return ("WARN", key, "provider_call event log unreadable (%s); claude refusal rate cannot be measured" % events_path, "", meta)
    text = read_tail_text(events_path, max_bytes)
    try:
        if os.path.getsize(events_path) > max_bytes:
            text = text.split("\n", 1)[-1]  # drop the partial first line of a mid-file seek
    except OSError:
        pass
    calls, bad = [], 0
    for line in text.splitlines():
        if "provider_call/completed" not in line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            bad += 1
            continue
        if not isinstance(ev, dict) or ev.get("type") != "provider_call/completed":
            continue
        p = ev.get("payload")
        if not isinstance(p, dict) or p.get("role") != "hunter":
            continue
        if str(p.get("provider", "")).strip().lower() != CLAUDE_REFUSAL_PROVIDER:
            continue
        calls.append((int(ev.get("unix") or 0), p))
    calls = [p for _u, p in sorted(calls, key=lambda c: c[0])][-CLAUDE_REFUSAL_WINDOW:]
    total = len(calls)
    flagged = [p for p in calls if str(p.get("failure_class", "")).strip() == CLAUDE_REFUSAL_FAILURE_CLASS]
    present = sum(1 for p in calls if str(p.get("failure_class", "")).strip())
    leads, by_model = {}, {}
    for p in calls:
        m = str(p.get("model", "")).strip() or "unknown"
        slot = by_model.setdefault(m, {"refusals": 0, "cycles": 0})
        slot["cycles"] += 1
    for p in flagged:
        lead = str(p.get("lead_key", "")).strip() or "breadth(no lead)"
        leads[lead] = leads.get(lead, 0) + 1
        by_model[str(p.get("model", "")).strip() or "unknown"]["refusals"] += 1
    for slot in by_model.values():
        slot["rate"] = slot["refusals"] / float(slot["cycles"])
    rate = (len(flagged) / float(total)) if total else 0.0
    meta.update({
        "unparseable_lines": bad, "window_cycles": total, "claude_content_flag": len(flagged), "rate": rate,
        "failure_class_present": present, "by_model": by_model,
        "top_leads": sorted(leads.items(), key=lambda kv: (-kv[1], kv[0]))[:5],
        "models": sorted(m for m, s in by_model.items() if s["refusals"]),
    })
    if total >= CLAUDE_REFUSAL_MIN_SAMPLE and present == 0:
        return ("WARN", key, "none of the last %d claude hunter calls carries a failure_class field; refusal rate cannot be "
                "measured (typed field missing or renamed)" % total, "", meta)
    if total < CLAUDE_REFUSAL_MIN_SAMPLE or rate <= CLAUDE_REFUSAL_RATE_THRESHOLD:
        return ("OK", key, "claude refusal rate %.0f%% over last %d call(s) (%d refused; threshold %.0f%%, min sample %d)"
                % (rate * 100, total, len(flagged), CLAUDE_REFUSAL_RATE_THRESHOLD * 100, CLAUDE_REFUSAL_MIN_SAMPLE), "", meta)
    detail = ("claude refusal rate %.0f%% (%d of last %d claude hunter calls, threshold %.0f%%); top refused leads: %s; models: %s"
              % (rate * 100, len(flagged), total, CLAUDE_REFUSAL_RATE_THRESHOLD * 100,
                 ", ".join("%s x%d" % kv for kv in meta["top_leads"]) or "none",
                 ", ".join("%s %d/%d" % (m, s["refusals"], s["cycles"]) for m, s in sorted(by_model.items())) or "none"))
    action = ("claude refusal spike: overseer files a source request anchored to runner/lib/hunt-work-order.mjs (prompt framing) and "
              "runner/hunt-orchestrator.mjs (content-flag classifier); backend stays up and refused leads stay live")
    return ("WARN", key, detail, action, meta)


def check_operator_review_completion(root=None, now_unix=None):
    """A live review job is useful only if a typed run has completed in the last day.

    The newest state may be `skipped` while an earlier run is still fresh, so
    completion age comes from history, not from the latest run's status alone.
    """
    base = os.path.join(root or ROOT, "data", "operator_review")
    latest = read_json_file(os.path.join(base, "latest.json"))
    if not isinstance(latest, dict):
        return ("OK", "operator-review-completion", "no operator-review state yet", "")

    def unix_time(value):
        if not value:
            return 0
        try:
            parsed = datetime.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=datetime.timezone.utc)
            return int(parsed.timestamp())
        except (TypeError, ValueError, OverflowError):
            return 0

    last_complete = unix_time(latest.get("completed_at")) if latest.get("status") == "complete" else 0
    first_started = unix_time(latest.get("started_at"))
    history = os.path.join(base, "history.jsonl")
    try:
        with open(history, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    row = json.loads(line)
                except (TypeError, ValueError):
                    continue
                if not isinstance(row, dict):
                    continue
                started = unix_time(row.get("started_at"))
                if started and (not first_started or started < first_started):
                    first_started = started
                if row.get("status") == "complete":
                    last_complete = max(last_complete, unix_time(row.get("completed_at")))
    except OSError:
        pass
    now_ts = int(now_unix if now_unix is not None else now())
    reference = last_complete or first_started
    if not reference:
        return ("WARN", "operator-review-completion", "typed operator-review state has no valid completion or start timestamp",
                "repair the operator-review state producer and inspect data/operator_review/latest.json")
    age = max(0, now_ts - reference)
    reason = str(latest.get("detail") or latest.get("status") or "unknown")[:100]
    if age > 24 * 3600:
        label = "last completion" if last_complete else "first run without completion"
        return ("WARN", "operator-review-completion",
                "%s %dh ago; latest=%s: %s" % (label, age // 3600, latest.get("status") or "unknown", reason),
                "repair the typed operator-review provider/quiet gate shown in data/operator_review/latest.json and verify a complete run")
    return ("OK", "operator-review-completion", "last completion %dh ago" % (age // 3600) if last_complete else
            "first run awaiting completion for %dh" % (age // 3600), "")


SLACK_DELIVERY_DARK_SEC = 24 * 3600


def check_operator_notify_channel(root=None, now_unix=None, max_bytes=8 * 1024 * 1024):
    """Operator alerts (package readiness, retackle, findings) reach the operator only through the Slack
    webhook, and every sender appends a typed row (ok/type/reason/unix) to data/learning/slack_delivery.jsonl.
    2026-12-03..14 the webhook value was empty: 1649 alerts, 154 of them package_readiness, went undelivered
    for 11 days and no check read that ledger, so a dark operator channel was invisible."""
    path = os.path.join(root or ROOT, "data", "learning", "slack_delivery.jsonl")
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            lines = f.read().decode("utf-8", "replace").splitlines()
    except OSError:
        return ("OK", "operator-notify-channel", "no slack delivery ledger yet", "")
    if size > max_bytes and lines:
        lines = lines[1:]  # the tail read starts mid-row
    rows = []
    for line in lines:
        try:
            row = json.loads(line)
        except (TypeError, ValueError):
            continue
        if isinstance(row, dict):
            rows.append(row)

    def unix_of(row):
        try:
            return int(row.get("unix") or 0)
        except (TypeError, ValueError):
            return 0

    last_ok = max((unix_of(r) for r in rows if r.get("ok") is True), default=0)
    undelivered = [r for r in rows if r.get("ok") is not True and unix_of(r) > last_ok]
    if not undelivered:
        return ("OK", "operator-notify-channel", "no undelivered operator alerts", "")
    now_ts = int(now_unix if now_unix is not None else now())
    dark_since = last_ok or min(unix_of(r) for r in undelivered)
    age = max(0, now_ts - dark_since)
    if age < SLACK_DELIVERY_DARK_SEC:
        return ("OK", "operator-notify-channel",
                "%d undelivered alert(s) within %dh of the last delivery" % (len(undelivered), age // 3600), "")
    from collections import Counter
    by_type = Counter(str(r.get("type") or "unknown") for r in undelivered)
    by_reason = Counter(str(r.get("reason") or "unknown") for r in undelivered)
    detail = "operator alerts undelivered for %dh (%s %s): %d alert(s); types %s; reasons %s" % (
        age // 3600, "last delivery" if last_ok else "first failure",
        time.strftime("%Y-%m-%d %H:%M", time.localtime(dark_since)), len(undelivered),
        ", ".join("%s=%d" % kv for kv in by_type.most_common()),
        ", ".join("%s=%d" % kv for kv in by_reason.most_common()))
    return ("WARN", "operator-notify-channel", detail,
            "operator: set submission_staging.slack_webhook in config/runtime.yaml to a valid https webhook "
            "(read through scripts/slack-webhook-lib.sh), restart the hunter so it re-reads "
            "APPLEWORM_SLACK_WEBHOOK, then review the undelivered package_readiness rows in "
            "data/learning/slack_delivery.jsonl")


def check_operator_owned_hold_untyped(root=None):
    """An owner flag alone cannot keep a package out of autonomous work."""
    base = os.path.join(root or ROOT, "submissions")
    try:
        names = sorted(os.listdir(base))
    except OSError:
        names = []
    stale = []
    for name in names:
        pkg = os.path.join(base, name)
        if name == "quarantine" or not os.path.isdir(pkg):
            continue
        info = read_package_status_file(pkg)
        if info and info.get("status") in ("hold", "not-ready") and \
                (info.get("owner") or "").strip().lower() == "operator" and \
                not operator_hold_has_typed_reason(info):
            stale.append(name)
    if not stale:
        return ("OK", "operator-owned-hold-untyped", "no unattributed operator-owned package holds", "")
    return ("WARN", "operator-owned-hold-untyped",
            "%d operator-owned hold(s) lack owner_reason/owner_set_by/owner_set_unix: %s" %
            (len(stale), "; ".join(stale[:4])),
            "re-own these holds to autonomous with package-status, or record a typed human prerequisite with provenance")


OVERSEER_STRANDED_REF_PREFIXES = ("refs/heads/overseer/",)


def _git_out(root, args, timeout=20):
    try:
        r = subprocess.run(["git", "-C", root] + list(args), capture_output=True, text=True, timeout=timeout)
    except Exception:
        return None
    return r.stdout if r.returncode == 0 else None


def check_overseer_stranded_commits(root=None, main_ref="main"):
    """Overseer fix commits made in a side worktree/branch never reach the live tree unless they
    are landed on main. Five passes on 2026-10-16/17 produced fixes for two source requests only on
    overseer/* branches and detached .overseer-owned-chain, so both requests stayed `unfixed`.
    A ref is LANDED when merging it into main yields main's own tree (git merge-tree), so the check
    keys on git object state, not commit-message prose. WARN on any overseer/* branch or detached
    worktree HEAD whose merge would change main."""
    root = root or ROOT
    main_tree = (_git_out(root, ["rev-parse", main_ref + "^{tree}"]) or "").strip()
    if not main_tree:
        return ("OK", "overseer-stranded-commits", "no %s ref" % main_ref, "")
    refs = []
    for line in (_git_out(root, ["for-each-ref", "--format=%(refname) %(objectname)"] + list(OVERSEER_STRANDED_REF_PREFIXES)) or "").splitlines():
        parts = line.split()
        if len(parts) == 2:
            refs.append((parts[0][len("refs/heads/"):], parts[1]))
    wt_path = ""
    for line in (_git_out(root, ["worktree", "list", "--porcelain"]) or "").splitlines():
        if line.startswith("worktree "):
            wt_path, wt_head = line[len("worktree "):], ""
        elif line.startswith("HEAD "):
            wt_head = line[len("HEAD "):]
        elif line == "detached" and wt_path and os.path.realpath(wt_path) != os.path.realpath(root):
            if os.path.basename(wt_path).startswith(".overseer") or "/.worktrees/overseer" in wt_path:
                refs.append(("detached:" + os.path.relpath(wt_path, root), wt_head))
    stranded = []
    for name, sha in refs:
        if not sha:
            continue
        ahead = (_git_out(root, ["rev-list", "--count", "%s..%s" % (main_ref, sha)]) or "0").strip()
        if ahead in ("", "0"):
            continue
        merged = (_git_out(root, ["merge-tree", "--write-tree", main_ref, sha]) or "").splitlines()
        if merged and merged[0].strip() == main_tree:
            continue  # content already on main
        # Patch-id equivalence (the same signal runner/overseer-landing.mjs prunes on): every commit the ref adds has a
        # patch-identical twin on main. A fix re-landed under a new sha and then edited further on main no longer merges
        # to main's tree (merge-tree conflicts), yet nothing is stranded.
        cherry = (_git_out(root, ["cherry", main_ref, sha]) or "").split("\n")
        cherry = [c for c in cherry if c.strip()]
        if cherry and all(c.startswith("-") for c in cherry):
            continue
        stranded.append("%s(+%s)" % (name, ahead))
    if not stranded:
        return ("OK", "overseer-stranded-commits", "%d overseer ref(s), none stranded" % len(refs), "")
    return (
        "WARN", "overseer-stranded-commits",
        "%d overseer ref(s) carry commits not landed on %s: %s" % (len(stranded), main_ref, "; ".join(stranded[:6])),
        "land each stranded overseer fix on %s (verify + path-scoped commit with Closes-source-request), or archive a superseded ref under refs/overseer-archive/ and remove its worktree" % main_ref,
    )


LEAD_SELECTION_WINDOW_SEC = 6 * 3600
LEAD_SELECTION_MIN_SAMPLE = 6


def check_lead_selection(now_unix=None, events_path=None, escalations_path=None, max_bytes=8 * 1024 * 1024):
    # A hunter cycle that finds no leasable lead falls through to unleased breadth. Every
    # provider_call event carries the typed selection_lanes the cycle consulted, so a lane that
    # is never reached is visible structurally. Without this, every Claude cycle skipped
    # escalate-next for ~44h (2026-10-14..15) while 986 primitive-stage escalations sat open,
    # and no check fired because the hunter, overseer and queue each looked healthy alone.
    now_unix = int(now_unix if now_unix is not None else now())
    events_path = events_path or HUNT_LOG
    escalations_path = escalations_path or os.path.join(LEARN, "escalations.json")
    sample = []
    for line in read_tail_text(events_path, max_bytes).splitlines():
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if not isinstance(ev, dict) or ev.get("type") != "provider_call/completed":
            continue
        payload = ev.get("payload") or {}
        lanes = payload.get("selection_lanes")
        if payload.get("role") != "hunter" or not isinstance(lanes, list):
            continue
        if now_unix - int(ev.get("unix") or 0) > LEAD_SELECTION_WINDOW_SEC:
            continue
        sample.append((str(payload.get("prompt_mode") or ""), [str(x) for x in lanes]))
    if len(sample) < LEAD_SELECTION_MIN_SAMPLE:
        return ("OK", "lead-selection",
                "%d traced hunter cycle(s) in 6h; need %d to judge lane reach" % (len(sample), LEAD_SELECTION_MIN_SAMPLE), "")
    open_escalations = 0
    try:
        with open(escalations_path) as f:
            esc = json.load(f)
        rows = esc.values() if isinstance(esc, dict) else (esc if isinstance(esc, list) else [])
        open_escalations = sum(1 for r in rows if isinstance(r, dict) and r.get("status") == "open")
    except Exception:
        pass
    unforced = [lanes for mode, lanes in sample if mode == "breadth"]
    full_unforced = [lanes for lanes in unforced if "mode:full" in lanes]
    reached = sum(1 for lanes in full_unforced if "escalate-next" in lanes)
    outcome = lambda name: sum(1 for lanes in full_unforced if name in lanes)
    summary = ("%d/%d traced cycles fell through to unforced breadth; full-path escalate-next reached %d/%d "
               "(empty=%d cooled=%d non-actionable=%d); open escalations=%d" % (
                   len(unforced), len(sample), reached, len(full_unforced),
                   outcome("escalate-next:empty"), outcome("escalate-next:cooled"),
                   outcome("escalate-next:non-actionable"), open_escalations))
    if open_escalations > 0 and len(full_unforced) >= 3 and reached == 0:
        return ("WARN", "lead-selection", "escalate-next lane unreachable: " + summary,
                "fix nextEscalation lane gating so full-path cycles consult escalate-next before breadth fallback")
    if len(sample) >= 2 * LEAD_SELECTION_MIN_SAMPLE and len(unforced) * 2 >= len(sample):
        return ("WARN", "lead-selection", "queue supply mismatch: " + summary,
                "compare selection_lanes with [yield-cache] skip reasons; stop the producer emitting rows the hunter can never lease")
    return ("OK", "lead-selection", summary, "")


# ---- silent-outage detectors (2026-12-13) ----
# From 2026-12-03 to 2026-12-13 every hunter Claude call exited 127 because the loaded hunt job kept a stale
# HOME=<scrub placeholder> (launchd re-reads EnvironmentVariables only on bootout+bootstrap), while the
# provider probe ran in another env and every check stayed green. These checks read the REAL outcomes.
HUNTER_CALLS_WINDOW_SEC = 3 * 3600
HUNTER_CALLS_MIN_SAMPLE = 10
HUNTER_CALLS_STALE_OK_SEC = 6 * 3600
HUNTER_CALLS_TAIL_BYTES = 16 * 1024 * 1024
HUNTER_CALLS_ERROR_RATIO = 0.9


HEADROOM_PROXY_LOG = os.path.join(ROOT, "logs", "headroom-proxy.err")
HEADROOM_UPSTREAM_WINDOW_SEC = 3600
HEADROOM_UPSTREAM_MIN_SAMPLE = 10
HEADROOM_UPSTREAM_TAIL_BYTES = 8 * 1024 * 1024
_HEADROOM_TS_RE = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\d+ ")
_HEADROOM_STATUS_RE = re.compile(r"event=proxy_inbound_response\b.*\bpath=/v1/messages\b.*\bstatus=(\d{3})\b")


def check_headroom_proxy_upstream(now_unix=None, log_path=None, max_bytes=HEADROOM_UPSTREAM_TAIL_BYTES):
    """FAIL when the headroom proxy answered >=10 /v1/messages in 1h with zero 200s while upstream
    ConnectError dominates: the process holds stale resolver state after the host DNS recovered
    (2026-12-16/17: ~20h of 502s). Keys off the structured status= field and the ConnectError class."""
    now_unix = int(now_unix if now_unix is not None else now())
    text = read_tail_text(log_path or HEADROOM_PROXY_LOG, max_bytes)
    total = ok = conn_err = 0
    for line in text.splitlines():
        m = _HEADROOM_TS_RE.match(line)
        if not m:
            continue
        try:
            ts = time.mktime(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S"))
        except Exception:
            continue
        if now_unix - ts > HEADROOM_UPSTREAM_WINDOW_SEC:
            continue
        sm = _HEADROOM_STATUS_RE.search(line)
        if sm:
            total += 1
            ok += 1 if sm.group(1) == "200" else 0
        elif "Connection error to upstream API" in line and "ConnectError" in line:
            conn_err += 1
    if total < HEADROOM_UPSTREAM_MIN_SAMPLE:
        return ("OK", "headroom-proxy-upstream", "%d /v1/messages response(s) in 1h; need %d to judge" % (total, HEADROOM_UPSTREAM_MIN_SAMPLE), "")
    if ok == 0 and conn_err > 0:
        return ("FAIL", "headroom-proxy-upstream",
                "headroom answered %d /v1/messages in 1h with 0 status=200 and %d upstream ConnectError warning(s)" % (total, conn_err),
                "stale resolver state in the proxy process: launchctl kickstart -k gui/$(id -u)/com.appleworm.headroom")
    return ("OK", "headroom-proxy-upstream", "%d/%d /v1/messages ok in 1h" % (ok, total), "")


def check_hunter_provider_calls(now_unix=None, events_path=None, max_bytes=HUNTER_CALLS_TAIL_BYTES):
    now_unix = int(now_unix if now_unix is not None else now())
    events_path = events_path or HUNT_LOG
    text = read_tail_text(events_path, max_bytes)
    try:
        if os.path.getsize(events_path) > max_bytes:
            text = text.split("\n", 1)[-1]  # drop the partial first line of a mid-file seek
    except OSError:
        pass
    calls = []
    for line in text.splitlines():
        if "provider_call/completed" not in line:
            continue
        try:
            ev = json.loads(line)
        except Exception:
            continue
        if not isinstance(ev, dict) or ev.get("type") != "provider_call/completed":
            continue
        p = ev.get("payload") or {}
        if p.get("role") != "hunter":
            continue
        calls.append((int(ev.get("unix") or 0), str(p.get("provider") or "?"), str(p.get("status") or ""),
                      str(p.get("failure_class") or ""), p.get("exit_code")))
    recent = [c for c in calls if now_unix - c[0] <= HUNTER_CALLS_WINDOW_SEC]
    if len(recent) < HUNTER_CALLS_MIN_SAMPLE:
        return ("OK", "hunter-provider-calls",
                "%d hunter provider call(s) in 3h; need %d to judge" % (len(recent), HUNTER_CALLS_MIN_SAMPLE), "")
    oks = [c for c in calls if c[2] == "ok"]
    errs = [c for c in recent if c[2] != "ok"]
    recent_ok = [c for c in recent if c[2] == "ok"]
    last_ok = max((c[0] for c in oks), default=0)
    last_ok_txt = (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last_ok)) if last_ok else "none in tail")
    ratio = len(errs) / float(len(recent))
    stale_ok = (not last_ok) or (now_unix - last_ok > HUNTER_CALLS_STALE_OK_SEC)
    if recent_ok and ratio < HUNTER_CALLS_ERROR_RATIO and not stale_ok:
        return ("OK", "hunter-provider-calls",
                "%d/%d hunter calls failed in 3h; last ok %s" % (len(errs), len(recent), last_ok_txt), "")
    newest3 = sorted(calls, key=lambda c: c[0])[-3:]
    if len(newest3) == 3 and all(c[2] == "ok" for c in newest3):
        return ("OK", "hunter-provider-calls",
                "recovering: newest 3 calls ok; %d/%d failed in 3h; last ok %s" % (len(errs), len(recent), last_ok_txt), "")
    dom = {}
    for c in errs:
        dom[(c[1], c[3], c[4])] = dom.get((c[1], c[3], c[4]), 0) + 1
    (dprov, dclass, dexit), dn = max(dom.items(), key=lambda kv: kv[1]) if dom else (("?", "", None), 0)
    detail = ("hunter provider calls failing: %d/%d failed in 3h (dominant %s failure_class=%s exit_code=%s x%d); "
              "last ok call %s" % (len(errs), len(recent), dprov, dclass or "-", dexit, dn, last_ok_txt))
    hint = "inspect hunt_events provider_call/completed payloads and logs/hunt.err"
    if str(dexit) == "127":
        hint = ("executable not found: compare loaded launchd env `launchctl print gui/<uid>/com.appleworm.hunt` "
                "with the plist; HOME/PATH drift (fix: bootout+bootstrap the job, kickstart -k does not re-read env)")
    if dclass == "upstream-unavailable":
        hint = ("claude gateway/upstream 5xx: check logs/headroom-proxy.err for upstream ConnectError; "
                "kickstart com.appleworm.headroom (hunt stdout/stderr is ./hunt.log, not logs/hunt.err)")
    if str(dexit) == "1":
        plvl, _pk, pdetail, phint = check_headroom_proxy_upstream(now_unix)
        if plvl == "FAIL":
            detail += "; producer: " + pdetail
            hint = phint
    return ("FAIL", "hunter-provider-calls", detail, hint)


# --- launchd loaded-env drift ---
LAUNCHD_DRIFT_SELF_ONLY = ("com.appleworm.selfaudit", "com.appleworm.overseer")  # report only; reload needs a detached helper
LAUNCHD_ENV_KEYS = ("HOME", "PATH")


def _launchd_run(argv, timeout=15):
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "" if r.returncode else "")
    except Exception as e:
        return 127, str(e)


def _launchctl(runner, domain, *args):
    # system domain needs root (sudo -n); a daemon running as the owner may not reach gui/<uid>
    # directly, so try plain first and fall back to sudo -n.
    if domain.startswith("system"):
        return runner(["sudo", "-n", "launchctl", *args])
    rc, out = runner(["launchctl", *args])
    if rc != 0:
        rc2, out2 = runner(["sudo", "-n", "launchctl", *args])
        if rc2 == 0:
            return rc2, out2
    return rc, out


def parse_launchctl_print(text):
    env, in_env, running = {}, False, False
    for line in (text or "").splitlines():
        s = line.strip()
        if re.match(r"^state = running$", s):
            running = True
        if not in_env:
            if re.match(r"^environment = \{$", s):  # not "default environment" / "inherited environment"
                in_env = True
            continue
        if s == "}":
            in_env = False
            continue
        m = re.match(r"^(\w+) => (.*)$", s)
        if m:
            env[m.group(1)] = m.group(2)
    return {"env": env, "running": running}


def _plist_env(runner, plist):
    out = {}
    for key in LAUNCHD_ENV_KEYS:
        rc, val = runner(["plutil", "-extract", "EnvironmentVariables." + key, "raw", "-o", "-", plist])
        if rc == 0 and val.strip():
            out[key] = val.strip()
    return out


def _plist_wants_running(runner, plist):
    for key in ("RunAtLoad", "KeepAlive"):
        rc, val = runner(["plutil", "-extract", key, "raw", "-o", "-", plist])
        if rc == 0 and val.strip() not in ("", "false", "0"):
            return True
    return False


def _launchd_job_drift(runner, domain, label, plist, dir_exists):
    rc, out = _launchctl(runner, domain, "print", "%s/%s" % (domain, label))
    if rc != 0:
        return None  # not loaded
    loaded = parse_launchctl_print(out)
    want = _plist_env(runner, plist)
    problems = []
    for key in LAUNCHD_ENV_KEYS:
        if key in want and loaded["env"].get(key) != want[key]:
            problems.append("%s loaded=%s plist=%s" % (key, loaded["env"].get(key, "<unset>"), want[key]))
    home = loaded["env"].get("HOME")
    if home and not dir_exists(home):
        problems.append("loaded HOME dir %s does not exist" % home)
    return {"problems": problems, "running": loaded["running"]}


def _launchd_reload_job(runner, domain, label, plist, sleep):
    steps = []
    _launchctl(runner, domain, "bootout", "%s/%s" % (domain, label))
    for _ in range(10):
        if _launchctl(runner, domain, "print", "%s/%s" % (domain, label))[0] != 0:
            break
        sleep(1)
    rc, out = _launchctl(runner, domain, "bootstrap", domain, plist)
    if rc != 0:
        sleep(3)
        rc, out = _launchctl(runner, domain, "bootstrap", domain, plist)
    steps.append("bootstrap ok" if rc == 0 else "bootstrap rc=%s" % rc)
    if rc == 0 and _plist_wants_running(runner, plist):
        prc, pout = _launchctl(runner, domain, "print", "%s/%s" % (domain, label))
        if prc != 0 or not parse_launchctl_print(pout)["running"]:
            krc, _ = _launchctl(runner, domain, "kickstart", "%s/%s" % (domain, label))
            steps.append("kickstart ok" if krc == 0 else "kickstart rc=%s" % krc)
    return "%s/%s: %s" % (domain, label, ", ".join(steps))


def check_launchd_env_drift(runner=None, fix=None, owner_uid=None, agents_dir="/Library/LaunchAgents",
                            daemons_dir="/Library/LaunchDaemons", sleep=None, dir_exists=None):
    runner = runner or _launchd_run
    sleep = sleep or time.sleep
    dir_exists = dir_exists or os.path.isdir
    if fix is None:
        fix = os.environ.get("APPLEWORM_SELFAUDIT_FIX_LAUNCHD_DRIFT", "1").strip().lower() not in ("0", "false", "no", "off")
    uid = owner_uid if owner_uid is not None else os.getuid()
    jobs = []
    for d, domain in ((agents_dir, "gui/%d" % uid), (daemons_dir, "system")):
        try:
            names = sorted(n for n in os.listdir(d) if n.startswith("com.appleworm.") and n.endswith(".plist"))
        except OSError:
            continue
        jobs += [(domain, n[:-len(".plist")], os.path.join(d, n)) for n in names]
    if not jobs:
        return ("OK", "launchd-env-drift", "no com.appleworm launchd plists found", "")
    drifted, loaded_n = [], 0
    for domain, label, plist in jobs:
        d = _launchd_job_drift(runner, domain, label, plist, dir_exists)
        if d is None:
            continue
        loaded_n += 1
        if d["problems"]:
            drifted.append((domain, label, plist, d["problems"]))
    if not drifted:
        return ("OK", "launchd-env-drift", "%d loaded job(s) match plist HOME/PATH" % loaded_n, "")
    actions, still = [], []
    for domain, label, plist, problems in drifted:
        if not fix or label in LAUNCHD_DRIFT_SELF_ONLY:
            still.append((domain, label, problems, "report-only" if fix else "auto-fix disabled"))
            continue
        actions.append(_launchd_reload_job(runner, domain, label, plist, sleep))
        d2 = _launchd_job_drift(runner, domain, label, plist, dir_exists)
        if d2 is None or d2["problems"]:
            still.append((domain, label, d2["problems"] if d2 else ["not loaded after reload"], "reload did not clear drift"))
    n = len(drifted)
    if not still:
        detail = "%d job(s) had stale loaded env and were reloaded: %s" % (n, "; ".join(actions))
        return ("OK", "launchd-env-drift", detail, "launchd-env-drift auto-reloaded: " + "; ".join(actions))
    parts = ["%s/%s [%s] (%s)" % (dom, lab, "; ".join(pr), why) for dom, lab, pr, why in still]
    detail = "launchd loaded env drifted from plist for %d job(s): %s" % (len(still), " | ".join(parts))
    if actions:
        detail += "; actions: " + "; ".join(actions)
    hint = ("bootout+bootstrap the job (launchctl kickstart -k does not re-read EnvironmentVariables); "
            "selfaudit/overseer need a detached reload")
    return ("FAIL", "launchd-env-drift", detail, hint)


# --- generic launchd job-failure detector (default-open over the whole com.appleworm.* fleet) ---
# Explicit blacklist ONLY: label -> justification for jobs that legitimately exit non-zero.
# Empty on purpose; every other job that exits non-zero, or whose plist exists but is not loaded, is flagged.
LAUNCHD_FAILURE_ALLOW_NONZERO = {}
# KeepAlive auto-heal: launchd occasionally leaves a KeepAlive job dead after a clean exit (observed:
# jackalope AFL got SIGTERM, exit 0, never respawned for ~11h). State is keyed "domain/label".
LAUNCHD_KEEPALIVE_STATE = os.path.join(ROOT, "data", "launchd_keepalive_heal.json")
LAUNCHD_KEEPALIVE_KICK_MIN_SEC = 1800


def _launchd_disabled_labels(runner, domain):
    """Labels disabled in `launchctl print-disabled <domain>`; None when the probe did not complete."""
    rc, out = _launchctl(runner, domain, "print-disabled", domain)
    if rc != 0:
        return None
    return {m.group(1) for m in re.finditer(r'"([^"]+)"\s*=>\s*(?:disabled|true)\b', out or "")}


def _launchd_keepalive_state_load(path):
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _launchd_keepalive_state_save(path, state):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=1, sort_keys=True)
    os.replace(tmp, path)
LAUNCHD_FAILURE_STDERR_TAIL_BYTES = 8192
_LAUNCHD_SECRET_RES = (
    re.compile(r"(?i)\bBearer\s+\S+"),
    re.compile(r"\bsk-[A-Za-z0-9_\-]{6,}"),
    re.compile(r"[A-Za-z0-9+=_\-]{32,}"),  # long base64/hex/token run ("/" excluded so file paths survive)
)


def _redact_secrets(text):
    for rx in _LAUNCHD_SECRET_RES:
        text = rx.sub("<redacted>", text)
    return text


def _launchd_last_stderr_line(path, max_chars=160, max_bytes=LAUNCHD_FAILURE_STDERR_TAIL_BYTES):
    if not path:
        return ""
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes))
            data = f.read().decode("utf-8", "replace")
    except OSError:
        return ""
    for line in reversed(data.splitlines()):
        line = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line).strip()  # strip ANSI colour codes
        if line:
            return _redact_secrets(line)[:max_chars]
    return ""


def parse_launchctl_job_state(text):
    out = {"state": "", "exit": None, "never_exited": False, "runs": None, "signal": ""}
    for line in (text or "").splitlines():
        s = line.strip()
        m = re.match(r"^state = (.+)$", s)
        if m and not out["state"]:
            out["state"] = m.group(1).strip()
            continue
        m = re.match(r"^last exit code = (.+)$", s)
        if m:
            v = m.group(1).strip()
            if re.fullmatch(r"-?\d+", v):
                out["exit"] = int(v)
            else:
                out["never_exited"] = True
            continue
        m = re.match(r"^runs = (\d+)$", s)
        if m:
            out["runs"] = int(m.group(1))
            continue
        m = re.match(r"^last terminating signal = (.+)$", s)
        if m:
            out["signal"] = m.group(1).strip()
    return out


LAUNCHD_FAILURE_RECOVERED_SEC = int(env_float("APPLEWORM_LAUNCHD_FAILURE_RECOVERED_SEC", 600))


def _etime_seconds(etime):
    """ps etime ([[dd-]hh:]mm:ss) -> seconds, None when unparseable."""
    m = re.match(r"^\s*(?:(\d+)-)?(?:(\d+):)?(\d+):(\d+)\s*$", etime or "")
    if not m:
        return None
    d, h, mi, se = (int(x) if x else 0 for x in m.groups())
    return ((d * 24 + h) * 60 + mi) * 60 + se


def _launchd_pid_uptime(pid):
    try:
        proc = subprocess.run(["ps", "-o", "etime=", "-p", str(int(pid))], capture_output=True, text=True, timeout=5)
    except Exception:
        return None
    return _etime_seconds(proc.stdout) if proc.returncode == 0 else None


def check_launchd_job_failures(runner=None, owner_uid=None, agents_dir="/Library/LaunchAgents",
                               daemons_dir="/Library/LaunchDaemons", stderr_reader=None, allow=None,
                               uptime_reader=None, fix=None, state_path=None, disabled_reader=None,
                               sleep=None, clock=None, kick_min_sec=None):
    import plistlib
    runner = runner or _launchd_run
    sleep = sleep or time.sleep
    clock = clock or time.time
    disabled_reader = disabled_reader or (lambda dom: _launchd_disabled_labels(runner, dom))
    state_path = state_path or LAUNCHD_KEEPALIVE_STATE
    if fix is None:
        fix = os.environ.get("APPLEWORM_SELFAUDIT_FIX_LAUNCHD_KEEPALIVE", "1").strip().lower() not in ("0", "false", "no", "off")
    if kick_min_sec is None:
        try:
            kick_min_sec = int(os.environ.get("APPLEWORM_LAUNCHD_KEEPALIVE_KICK_MIN_SEC", LAUNCHD_KEEPALIVE_KICK_MIN_SEC))
        except ValueError:
            kick_min_sec = LAUNCHD_KEEPALIVE_KICK_MIN_SEC
    running_keys, heal_ok = set(), set()
    uptime_reader = uptime_reader or _launchd_pid_uptime
    stderr_reader = stderr_reader or _launchd_last_stderr_line
    allow = LAUNCHD_FAILURE_ALLOW_NONZERO if allow is None else allow
    uid = owner_uid if owner_uid is not None else os.getuid()
    jobs = []
    for d, domain in ((agents_dir, "gui/%d" % uid), (daemons_dir, "system")):
        try:
            names = sorted(n for n in os.listdir(d) if n.startswith("com.appleworm.") and n.endswith(".plist"))
        except OSError:
            continue
        jobs += [(domain, n[:-len(".plist")], os.path.join(d, n)) for n in names]
    if not jobs:
        return ("OK", "launchd-job-failures", "no com.appleworm launchd plists found", "")
    flagged, ok_n, probed = [], 0, 0
    for domain, label, plist in jobs:
        try:
            with open(plist, "rb") as f:
                pl = plistlib.load(f)
        except Exception:
            pl = {}
        keepalive = bool(pl.get("KeepAlive"))
        rc, out = _launchctl(runner, domain, "print", "%s/%s" % (domain, label))
        if rc != 0:
            if re.search(r"(?i)could not find service|not find", out or ""):
                probed += 1
                flagged.append((domain, label, "plist exists but job is not loaded", None, pl))
            # otherwise the probe did not complete (no sudo, timeout, missing launchctl): not evidence
            continue
        probed += 1
        if label in allow:
            ok_n += 1
            continue
        st = parse_launchctl_job_state(out)
        running = st["state"] == "running"
        reasons, code = [], st["exit"]
        recovered = False
        if running and code not in (None, 0):
            # A job running steadily since its last non-zero exit has recovered: the exit code is history
            # (a KeepAlive proxy never exits 0). A crash-looping job restarts within the window and stays flagged.
            pm = re.search(r"(?m)^\s*pid = (\d+)\s*$", out or "")
            up = uptime_reader(int(pm.group(1))) if pm else None
            recovered = up is not None and up >= LAUNCHD_FAILURE_RECOVERED_SEC
        if code not in (None, 0) and not recovered:
            reasons.append("last exit code %d" % code)
            if code in (126, 127):
                reasons.append("executable/binary not found: check PATH/HOME in the loaded env and wrapper paths")
        if st["signal"] and not running and not re.search(r"Terminated: 15|SIGTERM", st["signal"]):
            reasons.append("killed by signal (%s)" % st["signal"])
        if running:
            running_keys.add("%s/%s" % (domain, label))
        if keepalive and not running and not reasons:
            reasons.append("KeepAlive job is not running (state=%s)" % (st["state"] or "unknown"))
            # Heal only the pure KeepAlive-left-dead case: never a non-zero exit / crash signal (those stay
            # report-only so a crash-loop is never kicked), a plist-disabled job, or the self-audit/overseer.
            if not pl.get("Disabled") and label not in LAUNCHD_DRIFT_SELF_ONLY:
                heal_ok.add("%s/%s" % (domain, label))
        if reasons:
            flagged.append((domain, label, "; ".join(reasons), code, pl))
        else:
            ok_n += 1
    if probed == 0:
        return ("SKIP", "launchd-job-failures", "launchctl print unavailable/incomplete for all %d job(s)" % len(jobs), "")
    actions, healed = {}, set()
    if fix:
        hstate = _launchd_keepalive_state_load(state_path)
        dirty = False
        for k in list(hstate):
            if k in running_keys:  # seen running: drop the paired-observation entry
                del hstate[k]
                dirty = True
        disabled_cache = {}
        for domain, label, why, code, pl in flagged:
            key = "%s/%s" % (domain, label)
            if key not in heal_ok:
                continue
            if domain not in disabled_cache:
                try:
                    disabled_cache[domain] = disabled_reader(domain)
                except Exception:
                    disabled_cache[domain] = None
            dis = disabled_cache[domain]
            if dis is None:
                actions[key] = "no auto-kick (print-disabled unavailable)"
                continue
            if label in dis:
                actions[key] = "no auto-kick (label disabled)"
                continue
            t = clock()
            ent = hstate.get(key)
            if not isinstance(ent, dict) or not ent.get("first_seen_down_unix"):
                hstate[key] = {"first_seen_down_unix": int(t), "last_kick_unix": (ent or {}).get("last_kick_unix", 0) if isinstance(ent, dict) else 0}
                dirty = True
                actions[key] = "first observation down; will kickstart if still down after the window"
                continue
            try:
                throttle = int(pl.get("ThrottleInterval") or 10)
            except (TypeError, ValueError):
                throttle = 10
            window = max(2 * throttle, 600)
            seen = t - ent["first_seen_down_unix"]
            if seen < window:
                actions[key] = "down %ds, kickstart after %ds" % (seen, window)
                continue
            since_kick = t - (ent.get("last_kick_unix") or 0)
            if since_kick < kick_min_sec:
                actions[key] = "kickstart rate-limited (last kick %ds ago, min %ds)" % (since_kick, kick_min_sec)
                continue
            rc, kout = _launchctl(runner, domain, "kickstart", key)
            ent["last_kick_unix"] = int(t)
            hstate[key] = ent
            dirty = True
            if rc != 0:
                actions[key] = "launchctl kickstart rc=%d" % rc
                continue
            sleep(3)
            rc2, out2 = _launchctl(runner, domain, "print", key)
            if rc2 == 0 and parse_launchctl_job_state(out2)["state"] == "running":
                healed.add(key)
                actions[key] = "kickstarted, now running"
            else:
                actions[key] = "kickstarted, still not running"
        if dirty:
            try:
                _launchd_keepalive_state_save(state_path, hstate)
            except OSError as e:
                actions["state"] = "state write failed: %s" % e
    if not flagged:
        return ("OK", "launchd-job-failures", "%d com.appleworm launchd job(s) have no failing exit state" % ok_n, "")
    if healed and all("%s/%s" % (d_, l_) in healed for d_, l_, _w, _c, _p in flagged):
        return ("OK", "launchd-job-failures",
                "auto-kickstarted: %s" % ", ".join(sorted(healed)),
                "launchd-job-failures auto-kickstarted KeepAlive job(s) launchd left dead: " + ", ".join(sorted(healed)))
    parts = []
    for domain, label, why, code, pl in flagged:
        tail = stderr_reader(pl.get("StandardErrorPath"))
        note = actions.get("%s/%s" % (domain, label))
        parts.append("%s/%s: %s%s%s" % (domain, label, why, (" | stderr: " + tail) if tail else "",
                                        (" | auto-heal: " + note) if note else ""))
    detail = "%d launchd job(s) failing: %s" % (len(flagged), " || ".join(parts))
    hint = ("read each job's StandardErrorPath for the cause; env drift (exit 126/127) is auto-reloaded by "
            "launchd-env-drift, other failures need a fix in the job/wrapper (report-only)")
    return ("WARN", "launchd-job-failures", detail, hint)


# --- scrub placeholder in runtime code (policy lives in scripts/scrub_path_policy.py) ---
def check_runtime_placeholder_paths(root=None, runner=None):
    sys.path.insert(0, script_dir())
    try:
        import scrub_path_policy
    finally:
        sys.path.remove(script_dir())
    rc, hits = scrub_path_policy.runtime_placeholder_hits(root or ROOT, runner)
    if rc not in (0, 1):
        return ("OK", "runtime-placeholder-paths", "git grep unavailable (rc=%s); skipped" % rc, "")
    if not hits:
        return ("OK", "runtime-placeholder-paths", "no scrub placeholder in tracked runtime sources", "")
    shown = ", ".join(hits[:10]) + (" ... +%d more" % (len(hits) - 10) if len(hits) > 10 else "")
    return ("WARN", "runtime-placeholder-paths",
            "open-source scrub placeholder in runtime code (%d file(s)): %s" % (len(hits), shown),
            "derive HOME/ROOT at runtime instead of hardcoding the placeholder")


def check_false_positive_suppression_health():
    # A compiler-codegen-phantom only suppresses future variant-diff churn when it
    # carries a binary:function -location for the benign-codegen suppressor to key on;
    # unanchored ones suppress nothing and the churn re-fires every build. This is the
    # structured signal the overseer previously lacked (it saw killed-fp counts rising
    # and assumed health, while 162/164 phantoms were silently non-suppressing).
    path = os.path.join(LEARN, "false_positives.jsonl")
    rows = []
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except Exception:
                    pass
    except FileNotFoundError:
        return ("OK", "fp-suppression-health", "no false-positive ledger yet", "")

    def dclass(r):
        return str(r.get("disproof_class") or r.get("-disproof-class") or "").strip().lower()

    def loc(r):
        return str(r.get("location") or r.get("-location") or "")

    def symbol_of(r):
        l = loc(r)
        i = l.find(":")
        return l[i + 1:].strip(" *?") if i > 0 else ""

    # Mirror of benignCodegenSymbolIsAddressPlaceholder in
    # internal/huntstrategy/learning/false_positives.go (the suppressor's source of truth).
    # A sub_/FUN_/loc_ + bare-hex name is a per-build disassembler auto-name, not a durable
    # anchor; read-side classification only, so the two never gate differently.
    _addr_placeholder_re = re.compile(r"(?i)^(sub|fun|loc|unk|off)_[0-9a-f]{5,}$")

    def addr_placeholder(r):
        return bool(_addr_placeholder_re.match(symbol_of(r)))

    def anchored(r):
        return symbol_of(r) != "" and not addr_placeholder(r)

    def ts(r):
        try:
            return float(r.get("unix") or r.get("ts") or 0)
        except Exception:
            return 0.0

    ccp = [r for r in rows if dclass(r) == "compiler-codegen-phantom"]
    if not ccp:
        return ("OK", "fp-suppression-health", "no compiler-codegen-phantom rows", "")
    # Three buckets. blank = no function half at all (the guard-bypass case the branches below
    # diagnose). addr_named = carried a binary:function location but the symbol is a per-build
    # disassembler name (sub_<hex>), so it can never re-match across builds and re-fires on every
    # lead that touches the image -- expected, NOT a suppressor bug. anchored = a durable symbol.
    blank = [r for r in ccp if symbol_of(r) == ""]
    addr_named = [r for r in ccp if symbol_of(r) != "" and addr_placeholder(r)]
    unanchored = blank
    now_s = time.time()
    anchored_n = len(ccp) - len(blank) - len(addr_named)
    pct = round(100 * anchored_n / len(ccp)) if ccp else 100
    sym_counts = {}
    for r in ccp:
        if anchored(r):
            sym_counts[symbol_of(r)] = sym_counts.get(symbol_of(r), 0) + 1
    recurring = sorted([(s, c) for s, c in sym_counts.items() if c >= 3], key=lambda x: -x[1])[:3]

    # Distinguish an ACTIVE producer bypass (actionable) from a pre-guard LEGACY
    # backlog (producer already fixed; drains on its own). A raw "unanchored in
    # last 7d" count cannot tell them apart and kept the WARN red for a week
    # after the guard landed, telling the overseer to chase a nonexistent
    # producer bypass and masking any real regression.
    guard_present, guard_epoch = _codegen_phantom_guard_epoch()
    guard_slack = 300  # tolerate same-commit-window clock skew
    if not guard_present:
        recent_unanchored = [r for r in unanchored if now_s - ts(r) < 7 * 86400]
        if recent_unanchored:
            return ("WARN", "fp-suppression-health",
                    "%d unanchored compiler-codegen-phantom killed-fp(s) in last 7d and the data-layer guard is MISSING from false_positives.go; anchored=%d%% (%d/%d)" % (len(recent_unanchored), pct, anchored_n, len(ccp)),
                    "restore the compiler-codegen-phantom -location guard in internal/huntstrategy/learning/false_positives.go (RecordFalsePositiveClassified) so the producer can no longer mint unanchored phantoms")
    else:
        post_guard = [r for r in unanchored
                      if guard_epoch is not None and ts(r) > guard_epoch + guard_slack]
        if post_guard:
            return ("WARN", "fp-suppression-health",
                    "%d unanchored compiler-codegen-phantom killed-fp(s) minted AFTER the data-layer guard landed; anchored=%d%% (%d/%d)" % (len(post_guard), pct, anchored_n, len(ccp)),
                    "a writer is bypassing RecordFalsePositiveClassified; find the producer appending killed-fp rows outside the guarded chokepoint")
        legacy = [r for r in unanchored
                  if not (guard_epoch is not None and ts(r) > guard_epoch + guard_slack)]
        if legacy:
            newest = max((ts(r) for r in legacy), default=0.0)
            drains_in_days = max(0, int((7 * 86400 - (now_s - newest)) / 86400)) if newest else 0
            return ("OK", "fp-suppression-health",
                    "%d legacy pre-guard unanchored compiler-codegen-phantom row(s) suppress nothing; producer now guarded in false_positives.go. anchored=%d%% (%d/%d); backlog is cosmetic and ages out of 7d analytics in ~%dd" % (len(legacy), pct, anchored_n, len(ccp), drains_in_days),
                    "")
    if recurring:
        return ("WARN", "fp-suppression-health",
                "codegen-phantom symbols re-killed despite suppression: %s; anchored=%d%%" % (recurring, pct),
                "benign-codegen suppressor not catching these at diff time; verify RecordBenignCodegenFalsePositive keys match the differ lead symbols")
    if addr_named:
        syms = sorted({symbol_of(r) for r in addr_named})
        return ("OK", "fp-suppression-health",
                "%d codegen-phantom row(s) anchored on address-placeholder symbols (%s) cannot suppress across builds -- the vaddr name is re-assigned every rebase, so the same churn re-fires on each lead that hits the image; anchored=%d%% (%d/%d)" % (
                    len(addr_named), ", ".join(list(syms)[:3]), pct, anchored_n, len(ccp)),
                "re-disprove with a disasm glob (or a real symbol) so the suppressor has a build-stable anchor; an address name is not a durable key")
    return ("OK", "fp-suppression-health",
            "codegen-phantom suppression healthy: anchored=%d%% (%d/%d), 0 recent unanchored, 0 recurring, 0 address-named" % (pct, anchored_n, len(ccp)),
            "")


def run_git_push_relay(remote, branch, timeout=180):
    """Run the bounded git push relay. Returns OK, FAIL, MISSING, or TIMEOUT."""
    if not PUSH_AUTORELAY:
        return "DISABLED"
    if not os.path.exists(GIT_PUSH_RELAY):
        return "MISSING"
    env = os.environ.copy()
    env["APPLEWORM_GIT_PUSH_REMOTE"] = remote or "origin"
    env["APPLEWORM_GIT_PUSH_BRANCH"] = "main" if branch in ("", "HEAD", None) else str(branch)
    try:
        proc = subprocess.run(
            [GIT_PUSH_RELAY, ROOT],
            cwd=ROOT,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    except Exception:
        return "FAIL"
    return "OK" if proc.returncode == 0 else "FAIL"


def parse_hunt_digest_status(text):
    last = None
    for line in (text or "").splitlines():
        if "[digest " not in line or "providers=" not in line:
            continue
        m = re.search(
            r"\[digest [^\]]+\]\s+(\d+) completed cycles, active=(\d+), launched=(\d+).*?"
            r"providers=([^,|\s]+)",
            line,
        )
        if not m:
            continue
        providers = dict(re.findall(r"([a-z0-9-]+):([^/]+)", m.group(4), re.I))
        if "claude" not in providers or "codex" not in providers:
            continue
        last = {
            "completed": int(m.group(1)),
            "active": int(m.group(2)),
            "launched": int(m.group(3)),
            "claude": providers["claude"],
            "codex": providers["codex"],
            "providers": providers,
        }
    return last


def recent_hunt_digest_status(max_bytes=131072):
    path = os.path.join(ROOT, "hunt.log")
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes), os.SEEK_SET)
            text = f.read().decode("utf-8", "replace")
    except Exception:
        return None
    return parse_hunt_digest_status(text)


def read_tail_text(path, max_bytes=131072):
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - max_bytes), os.SEEK_SET)
            return f.read().decode("utf-8", "replace")
    except Exception:
        return ""


def git_worktree_clean():
    return sh("git -C %s status --short 2>/dev/null" % shlex.quote(ROOT)).strip() == ""


GENERATED_LEARNING_CHECKPOINT_PATHS = {
    "data/learning/coverage.json",
    "data/learning/knowledge.json",
    "data/learning/strategy.json",
}


def git_status_short_path(line):
    line = (line or "").rstrip()
    if not line:
        return ""
    if len(line) >= 4 and line[2] == " ":
        path = line[3:]
    else:
        parts = line.split(maxsplit=1)
        path = parts[1] if len(parts) > 1 else ""
    if " -> " in path:
        path = path.rsplit(" -> ", 1)[1]
    return path.strip().strip('"')


def git_deploy_block_clearance_clean():
    if git_worktree_clean():
        return True
    out = sh("git -C %s status --short 2>/dev/null" % shlex.quote(ROOT))
    rows = [ln for ln in out.splitlines() if ln.strip()]
    return bool(rows) and all(
        git_status_short_path(row) in GENERATED_LEARNING_CHECKPOINT_PATHS
        for row in rows
    )


def git_unpushed_count():
    for ref in ("@{u}", "origin/main"):
        out = sh("cd %s && git rev-list --count %s..HEAD 2>/dev/null" % (shlex.quote(ROOT), shlex.quote(ref))).strip()
        if out.isdigit():
            return int(out)
    return None


def update_push_unpushed_state(prev, branch, unpushed, head, now_ts):
    if not (str(unpushed).strip().isdigit() and int(str(unpushed).strip()) > 0 and head):
        return {}, 0
    count = int(str(unpushed).strip())
    sig = "%s:%s:%s" % (branch or "main", count, head)
    old = prev if isinstance(prev, dict) else {}
    first_seen = int(old.get("first_seen", now_ts)) if old.get("sig") == sig else now_ts
    state = {
        "sig": sig,
        "branch": branch or "main",
        "head": head,
        "count": count,
        "first_seen": first_seen,
    }
    return state, max(0, now_ts - first_seen)


def git_commit_is_current_or_ancestor(commit):
    commit = (commit or "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", commit):
        return False
    head = sh("git -C %s rev-parse HEAD 2>/dev/null" % shlex.quote(ROOT)).strip()
    if not head:
        return False
    if head.startswith(commit.lower()) or commit.lower().startswith(head[:len(commit)].lower()):
        return True
    return subprocess.run(
        ["git", "-C", ROOT, "merge-base", "--is-ancestor", commit, "HEAD"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ).returncode == 0


def deploy_block_resolved_by_runtime_state(tail):
    if not git_deploy_block_clearance_clean():
        return False
    refs = re.findall(r"(?:local commit is|head[:=]|commit)\s*`?([0-9a-fA-F]{7,40})", tail, re.I)
    if refs:
        return any(git_commit_is_current_or_ancestor(ref) for ref in refs)
    dirty_source_block = re.search(
        r"DIRTY_SOURCE_REFUSED|pre-existing dirty|runtime source dirty|dirty/untracked|untracked file|source dirty",
        tail,
        re.I,
    )
    if dirty_source_block:
        return git_unpushed_count() == 0
    transport_block = re.search(
        r"DEPLOY_BLOCKED:[^\n]*(?:ssh|auth|host|network|unreachable|permission denied|operation not permitted|connection|port)",
        tail,
        re.I,
    )
    if transport_block:
        return True
    return git_unpushed_count() == 0


def overseer_report_failure_cleared_by_later_success(lines):
    later = "\n".join(lines)
    if not later.strip():
        return False
    if re.search(r"\bPOST-CHANGE-VALIDATED\b", later):
        return True
    if re.search(r"\b(?:doctor:\s*healthy|doctor\s+healthy)\b", later, re.I):
        return True
    if re.search(r"\bself[_-]?audit\b[^\n]*(?:passed|rc=0|exit\s+0)\b", later, re.I):
        return True
    if re.search(r"\b(?:runner tests|go tests|go test|regression tests)\b[^\n]*(?:passed|green|rc=0)\b", later, re.I):
        return True
    return False


# logs/overseer.out re-prints every pipeline alert verbatim
# ("[overseer] pipeline alerts: self-audit CRIT [overseer]: overseer DEAD"). A health
# classifier that reads that log therefore re-detects its OWN prior finding on every
# pass and pins the alert forever. Runner echo lines are telemetry, never a fresh report.
OVERSEER_ALERT_ECHO_RE = re.compile(r"^\s*\[(?:overseer|hunt|hunter)\]\s+(?:\S+\s+)?alerts?\b", re.I)


def strip_runner_alert_echo(text):
    return "\n".join(
        ln for ln in (text or "").splitlines() if not OVERSEER_ALERT_ECHO_RE.match(ln)
    )


def overseer_process_live():
    """Single definition of 'the overseer is up' shared by the liveness finding and the
    report classifier, so a stale log claim can never outrank the live control plane."""
    return probe_any(
        critical_proc_alive("overseer.mjs"),
        critical_proc_alive("run-overseer.sh"),
        launchd_running("system/com.appleworm.overseer"),
        overseer_lock_held(),
    )


def classify_overseer_report_health(text):
    text = strip_runner_alert_echo(text or "")
    tail = "\n".join(text.splitlines()[-600:])
    low = tail.lower()
    if not tail.strip():
        return ("OK", "overseer-report", "no recent overseer report blockers in logs")
    if "overseer dead" in low:
        live = overseer_process_live()
        if live:
            return ("OK", "overseer-report", "stale overseer DEAD report preserved in log but the overseer is live now")
        if probe_incomplete(live):
            return ("WARN", "overseer-report", "log says overseer DEAD but the live liveness probe did not complete (transient-infra); not a restart blocker without a completed probe")
        return ("CRIT", "overseer-report", "recent self-audit report says overseer DEAD; restart com.appleworm.overseer before trusting changes")
    if re.search(r"\bdoctor\s+FAIL\b|Observed:\s*doctor FAIL", tail, re.I):
        healthy = live_doctor_healthy()
        if probe_incomplete(healthy):
            return ("WARN", "overseer-report", "log says doctor FAIL but the live doctor probe did not complete (transient-infra); no failed check observed")
        if not healthy:
            return ("CRIT", "overseer-report", "recent overseer/self-audit report says doctor FAIL")
    lines = tail.splitlines()
    for idx, line in enumerate(lines):
        if re.search(r"AssertionError|ERR_ASSERTION", line):
            if not overseer_report_failure_cleared_by_later_success(lines[idx+1:]):
                return ("CRIT", "overseer-report", "recent overseer regression test failed; fix runner tests before trusting autonomous changes")
            continue
        if not re.search(r"test-(overseer-source-reload|cap-health|yield-queue-lease|hunt-prompt-constraints|overseer-slack-summary|slack-wiring)\.mjs", line):
            continue
        if re.search(r"\b(?:FAIL|failed)\b", line, re.I) and not re.search(r"\bRED\b|before (?:the )?fix|before implementation|passed|green", line, re.I):
            return ("CRIT", "overseer-report", "recent overseer regression test failed; fix runner tests before trusting autonomous changes")
    deploy_blocked_at = max(tail.rfind("DEPLOY_BLOCKED"), low.rfind("deploy blocked"))
    deploy_recovered_at = max(
        tail.rfind("deploy-m2: complete"),
        tail.rfind("deployed to M2"),
        tail.rfind("M2 runner tests"),
        tail.rfind("M2 runtime was updated"),
        tail.rfind("self_audit strict rc=0"),
        tail.rfind("strict self-audit passed"),
        tail.rfind("git status clean"),
        tail.rfind("Deploy not attempted because no committed change remained"),
    )
    if deploy_blocked_at >= 0 and deploy_recovered_at <= deploy_blocked_at:
        if deploy_block_resolved_by_runtime_state(tail):
            return ("OK", "overseer-report", "previous deploy-block report is resolved by current clean runtime HEAD")
        m = re.search(r"DEPLOY_BLOCKED:\s*([^\n]+)", tail)
        reason = m.group(1).strip() if m else "deploy blocked in recent overseer change report"
        return ("WARN", "overseer-report", "recent overseer change was local-only: %s" % reason[:220])
    # A historical doctor WARN in the overseer log is not a current blocker if the live doctor
    # is healthy now. Without this clearance check, a stale preserved WARN from before the fix
    # blocks every subsequent deploy with EXIT=1 even though the runtime is healthy. Observed
    # 2026-07-31 after the unbanked-finding fix: the old report kept the gate red while M2
    # doctor passed. The live check is the authoritative signal; the log is only a hint.
    m = re.search(r"doctor WARN:\s*([^\n]+)", tail, re.I)
    if m:
        live_warn = live_doctor_healthy()
        if live_warn is True:
            return ("OK", "overseer-report", "stale doctor WARN preserved in log but live doctor is healthy")
        # A human-gated WARN is never a machine blocker, so it clears regardless of
        # whether the live probe reached a verdict.
        warn = "WARN:appleworm-mem doctor WARN: %s" % m.group(1).strip()
        if warn_line_is_human_gated(warn):
            return ("OK", "overseer-report", "recent doctor WARN is human-gated: %s" % m.group(1).strip()[:220])
        if probe_incomplete(live_warn):
            return ("WARN", "overseer-report", "log preserved a doctor WARN but the live doctor probe did not complete (transient-infra); no failed check observed")
        return ("WARN", "overseer-report", "recent self-audit report preserved doctor WARN: %s" % m.group(1).strip()[:220])
    return ("OK", "overseer-report", "recent overseer reports have no deploy/test/doctor blockers")


def recent_overseer_report_health():
    text = "\n".join(read_tail_text(p) for p in OVERSEER_REPORT_LOGS)
    return classify_overseer_report_health(text)


def classify_exploration_health(
    prev_cov,
    cov,
    cov_flat,
    runner,
    digest_status,
    recovery_available=True,
    previous_activity_unix=0,
    activity_unix=0,
):
    if activity_unix > previous_activity_unix:
        return 0, "OK", "coverage evidence advanced at %d across %d cells" % (activity_unix, cov)
    if prev_cov >= 0 and cov <= prev_cov and runner:
        if digest_status:
            both_providers_blocked = (
                digest_status.get("active", 0) == 0
                and digest_status.get("claude") == "capped"
                and digest_status.get("codex") in ("capped", "auth-dead")
            )
            if both_providers_blocked:
                return (
                    0,
                    "OK",
                    "coverage %d cells flat while both providers are unavailable; provider blocker owns liveness" % cov,
                )
            if digest_status.get("active", 0) > 0 and digest_status.get("completed", 0) == 0:
                return (
                    cov_flat,
                    "OK",
                    "coverage %d cells unchanged while cycle still active; wait for completed work before retread verdict" % cov,
                )
        if recovery_available is False:
            return (
                0,
                "OK",
                "coverage %d cells flat with no concrete recovery cell; executable artifact queue owns progress" % cov,
            )
        cov_flat += 1
        return (
            cov_flat,
            "WARN" if cov_flat >= COVERAGE_FLAT_TICKS else "OK",
            "coverage cells flat at %d for %d ticks (loop re-treading, not reaching new code; reconcile variant rows/evidence and rotate to ready needs-diff pairs)" % (cov, cov_flat),
        )
    return 0, "OK", "coverage %d cells (growing)" % cov


def exploration_finding_code(level, cov_flat):
    if level == "WARN" and cov_flat >= COVERAGE_FLAT_TICKS:
        return "coverage-flat"
    return ""


def frame_is_stale(fin_age_h, frame_focus_cooling):
    # Frame-stale fires on finding-age ALONE. It previously also required cov_flat >=
    # COVERAGE_FLAT_TICKS, but coverage grows by adding one-shot cells so cov_flat rarely
    # reaches the threshold; the CRIT then never fired even at last-find 160h. Coverage
    # growth must not mask a stale frame — the only suppressor is an in-progress focus
    # rotation (frame_focus_cooling). cov_flat is still computed for the coverage-flat WARN.
    return (fin_age_h > FRAME_STALE_H) and not frame_focus_cooling


def focus_covers_memory_corruption(focus):
    low = (focus or "").strip().lower()
    if low in ("memory-corruption", "memcorrupt", "memory", "prefer-memory", "prefer-memcorrupt", "memory-lean"):
        return True
    tokens = set(re.split(r"[^a-z0-9/_-]+", low))
    return bool(tokens.intersection({
        "memory-safety-codec",
        "type-confusion",
        "integer-overflow",
        "kernel-memory-corruption",
        "0-click-parser-memory-corruption",
        "target-flag-conversion",
    }))


def should_rotate_frame_focus(frame_stale, coverage_flat_stalled, frame_held_sec, frame_max_hold_sec):
    """Rotate for either a stale frame, sustained retreading, or the max-hold backstop."""
    return bool(frame_stale or coverage_flat_stalled or frame_held_sec >= frame_max_hold_sec)


def frame_rotation_target(cur_idx, mem_age_h):
    """Pick the next frame focus -> (idx, focus, held_for_memcorrupt).

    Two-writer clobber fix: overseer maybeUnstickStarvedMemcorrupt sets focus=prefer-memory while
    memory-corruption ($250K tier) is starved, but this round-robin used to overwrite it
    unconditionally ~1h later and re-starve the class. While memcorrupt is starved (same
    condition as the class-coverage WARN: age > CLASS_STARVE_H) hold prefer-memory, parking the
    idx ON prefer-memory so normal round-robin resumes from there once hunting clears the starve.
    """
    if mem_age_h > CLASS_STARVE_H and "prefer-memory" in FRAME_FOCUS_SEQUENCE:
        idx = FRAME_FOCUS_SEQUENCE.index("prefer-memory")
        return idx, "prefer-memory", True
    idx = (cur_idx + 1) % len(FRAME_FOCUS_SEQUENCE)
    return idx, FRAME_FOCUS_SEQUENCE[idx], False


def shell_quote(s):
    return shlex.quote(str(s))


def host_os_version_build():
    """(productVersion, buildVersion) of the current host, or ("", "") if sw_vers is unavailable."""
    def _sw(flag):
        try:
            return subprocess.run(["sw_vers", flag], capture_output=True, text=True, timeout=10).stdout.strip()
        except Exception:
            return ""
    return _sw("-productVersion"), _sw("-buildVersion")


def softwareupdate_list_raw():
    """Raw `softwareupdate --list` text (stdout+stderr), or None if the probe failed.
    Read-only: --list never installs. Slow + network-bound, so callers interval-cache it."""
    try:
        p = subprocess.run(
            ["/usr/sbin/softwareupdate", "--list"],
            capture_output=True, text=True, timeout=HOST_SEED_LIST_TIMEOUT_SEC,
        )
        if p.returncode != 0:
            return None
        return (p.stdout or "") + "\n" + (p.stderr or "")
    except Exception:
        return None


def parse_softwareupdate_macos_offer(out):
    """(label, build) of a macOS OS update offered by `softwareupdate --list`, else (None, None).
    A `Label: macOS ...` line is by construction a build newer than the host, since --list only
    offers updates; the `macOS ` prefix excludes Command Line Tools and other non-OS payloads."""
    for raw in (out or "").splitlines():
        m = re.search(r"Label:\s*(macOS\s+\S.*?)\s*$", raw.strip())
        if not m:
            continue
        label = m.group(1).strip().rstrip(",")
        if "-" in label:
            name, build = label.rsplit("-", 1)
            return name.strip(), build.strip()
        return label, ""
    return None, None


def host_seed_freshness(st, now_unix, list_fn=None, host_fn=None):
    """WARN when the host trails the newest build its enrolled seed offers.

    SURFACES the delta as an operator action; it never installs -- the host OS version is an
    operator decision (CLAUDE.md: 'the host decides the version, not the tooling'). The Tart SIP
    bases already track the host build; this closes the inverse blind spot where the host itself
    silently falls behind Apple's newest seed and the loop hunts/verifies stale code. The slow
    `softwareupdate --list` probe is cached for HOST_SEED_CHECK_INTERVAL_SEC and the finding is
    re-emitted from cache every tick so a genuine WARN stays latched instead of flapping.
    Returns (level, key, detail, action, cache)."""
    list_fn = list_fn or softwareupdate_list_raw
    host_fn = host_fn or host_os_version_build
    cache = dict(st.get("host_seed") or {})
    host_v, host_b = host_fn()
    stale = (now_unix - int(cache.get("ts", 0) or 0)) >= HOST_SEED_CHECK_INTERVAL_SEC
    moved = bool(host_b) and cache.get("host_build") != host_b
    if stale or moved:
        out = list_fn()
        if out is not None:
            label, build = parse_softwareupdate_macos_offer(out)
            cache = {
                "ts": now_unix,
                "host_version": host_v,
                "host_build": host_b,
                "offer_label": label or "",
                "offer_build": build or "",
            }
        elif not cache:
            # No prior reading and the probe failed: unknown, not an alarm. ts stays unset so the
            # next tick re-probes rather than waiting the full interval.
            return ("OK", "host-seed",
                    "host %s/%s; seed freshness unknown (softwareupdate --list probe failed; will retry)" % (
                        host_v or "?", host_b or "?"), "", {})
        # else: probe failed but a prior reading exists -- re-emit it unchanged.
    hv = cache.get("host_version") or host_v or "?"
    hb = cache.get("host_build") or host_b or "?"
    label = cache.get("offer_label") or ""
    build = cache.get("offer_build") or ""
    if label:
        detail = "host on %s/%s but its enrolled seed offers %s (%s), not installed yet" % (hv, hb, label, build or "?")
        action = (
            "auto-update handles this (operator policy 2026-11-12: the runtime host tracks the latest seed): "
            "com.appleworm.host-autoupdate installs %s and restarts within the hour, then com.appleworm.tart-base-refresh "
            "rebuilds the SIP bases; force it now with scripts/host-seed-autoupdate.sh. A sustained WARN here means "
            "auto-update is failing -- read logs/host-seed-autoupdate.log" % shell_quote(label)
        )
        return ("WARN", "host-seed", detail, action, cache)
    return ("OK", "host-seed",
            "host %s/%s is current with its enrolled seed (no newer macOS build offered)" % (hv, hb), "", cache)


def audit():
    st = load_state()
    maintenance_active, maintenance_detail = maintenance_restart_marker()
    maintenance_window_active, maintenance_window_detail = maintenance_window(
        st, now(), marker=(maintenance_active, maintenance_detail)
    )
    push_unpushed_state = {}
    findings = []  # (level, key, detail, code, meta) ; level in OK/WARN/CRIT

    def add(level, key, detail, code="", meta=None):
        findings.append((level, key, detail, code, dict(meta or {})))

    # ---- A. liveness ----
    # Absence of a restart-capable control-plane process is confirmed across ticks before it is
    # reported DEAD; see LIVENESS_DEAD_CONFIRM_SEC for the measured flap rate this suppresses.
    liveness_absent_since = dict(st.get("liveness_absent_since") or {})
    liveness_now = now()

    def liveness_add(state_key, name, live, suffix="", use_maintenance=True):
        level, detail, absent_since = classify_liveness(
            name,
            live,
            absent_since=liveness_absent_since.get(state_key),
            now_unix=liveness_now,
            suffix=suffix,
            maintenance_active=maintenance_window_active if use_maintenance else False,
            maintenance_detail=maintenance_window_detail if use_maintenance else "",
        )
        if absent_since:
            liveness_absent_since[state_key] = int(absent_since)
        else:
            liveness_absent_since.pop(state_key, None)
        add(level, state_key, detail)
        return level

    locally_disabled = local_appleworm_disabled()
    if locally_disabled:
        runner = False
        runner_process_live = False
        liveness_absent_since.clear()
        add("OK", "runner", "local launch disabled by data/APPLEWORM_LOCAL_DISABLED")
        add("OK", "overseer", "local launch disabled by data/APPLEWORM_LOCAL_DISABLED")
        add("OK", "reaper", "local launch disabled by data/APPLEWORM_LOCAL_DISABLED")
    else:
        runner_process_live = critical_proc_alive(HUNTER_ENTRYPOINT_RE)
        runner_live = probe_any(
            runner_process_live, hunt_launchd_running(), hunt_lock_held()
        )
        runner = bool(runner_live)
        liveness_add("runner", "hunt-orchestrator.mjs", runner_live)
        overseer_live = overseer_process_live()
        liveness_add("overseer", "overseer", overseer_live)
        reaper_live = probe_any(proc_alive("host_reaper.py"), launchd_running("system/com.appleworm.host-reaper"))
        reaper = bool(reaper_live)
        radd = mtime_age_min(os.path.join(ROOT, "logs", "host-reaper.log"))
        liveness_add(
            "reaper",
            "host-reaper",
            reaper_live,
            suffix=" (log %.0fm old)" % radd,
            use_maintenance=False,
        )

    cyc = latest_cycle()
    prev_cyc = st.get("cycle", -1)
    stall = st.get("cycle_stall", 0)
    huntlog_age = mtime_age_min(os.path.join(ROOT, "hunt.log"))
    active_hunter_work = hunter_active_child_work() if runner_process_live else []
    if locally_disabled:
        stall = 0
        add("OK", "cycle-progress", "local launch disabled; cycle progress not expected")
    elif probe_incomplete(runner_process_live):
        stall = 0
        add("WARN", "cycle-progress",
            "hunter process liveness UNKNOWN; hunt.log %.0fm old; stall classification skipped" % huntlog_age)
    elif not runner_process_live:
        stall = 0
        add("OK", "cycle-progress", "hunter process not observed; cycle progress handled by runner liveness")
    elif runner_process_live and huntlog_age >= HUNTLOG_IDLE_WARN_MIN and active_hunter_work:
        stall = 0
        first_work = active_hunter_work[0]
        add("OK", "cycle-progress",
            "cycle %d quiet %.0fm; active hunter child pid=%s age=%.0fm %s" % (
                cyc,
                huntlog_age,
                first_work.get("pid", "?"),
                int(first_work.get("age", 0) or 0) / 60.0,
                str(first_work.get("cmd", "")).replace("\n", " ")[:90],
            ))
    elif runner_process_live and huntlog_age >= HUNTLOG_IDLE_CRIT_MIN:
        stall += 1
        add("CRIT", "cycle-progress",
            "hunt.log quiet %.0fm (cycle %d, %d quiet ticks)" % (huntlog_age, cyc, stall))
    elif runner_process_live and huntlog_age >= HUNTLOG_IDLE_WARN_MIN:
        stall += 1
        add("WARN", "cycle-progress",
            "hunt.log quiet %.0fm (cycle %d, %d quiet ticks)" % (huntlog_age, cyc, stall))
    elif cyc >= 0 and prev_cyc >= 0 and cyc <= prev_cyc and runner_process_live:
        stall = 0
        add("OK", "cycle-progress",
            "cycle %d still active; hunt.log %.0fm old" % (cyc, huntlog_age))
    else:
        stall = 0
        add("OK", "cycle-progress", "cycle %d advancing" % cyc)

    stale_codex = stale_hunter_codex_children()
    if stale_codex:
        detail = "; ".join(
            "pid=%d pgid=%d age=%dm cmd=%s" % (r["pid"], r["pgid"], r["age"] // 60, r["cmd"][:90])
            for r in stale_codex[:3]
        )
        add("CRIT", "codex-child-age",
            "hunter-owned Codex child exceeded %.0fm timeout+grace: %s" % (CODEX_CHILD_MAX_SEC / 60.0, detail))
    else:
        add("OK", "codex-child-age", "no over-age hunter-owned Codex child")

    # ---- B. resources ----
    try:
        hl_mb = os.path.getsize(os.path.join(ROOT, "hunt.log")) / 1048576.0
    except Exception:
        hl_mb = 0
    add("WARN" if hl_mb > HUNTLOG_CAP_MB else "OK", "hunt.log-size", "hunt.log %.0fMB (cap %d)" % (hl_mb, HUNTLOG_CAP_MB))
    dg = disk_free_gb()
    add("CRIT" if dg < DISK_FLOOR_GB else "OK", "disk", "%dGB free (floor %d)" % (dg, DISK_FLOOR_GB))

    # Host seed freshness. The Tart bases track the host build, but nothing watched whether the
    # HOST itself trails Apple's newest enrolled seed, so a stale runtime host silently hunts and
    # verifies old code. This SURFACES the delta as an operator action; it never auto-updates.
    if locally_disabled:
        host_seed_cache = dict(st.get("host_seed") or {})
        add("OK", "host-seed", "local launch disabled; M2 runtime host seed-freshness is authoritative there")
    else:
        hs_level, hs_key, hs_detail, hs_action, host_seed_cache = host_seed_freshness(st, now())
        add(hs_level, hs_key, hs_detail, hs_action)

    # appleworm-mem health. Preserve WARN lines so non-fatal hygiene debt is visible
    # to the improvement loop instead of being hidden behind exit status 0.
    doc_rc, doc_out = run_appleworm_doctor()
    doc_fails = augment_doctor_health_lines(doctor_fail_lines(doc_out))
    doc_rc, doc_fails = filter_self_audit_doctor_probe_failures(doc_rc, doc_fails)
    doc_rc, doc_fails, ignored_local_doctor_fails = filter_local_disabled_doctor_failures(doc_rc, doc_fails, locally_disabled)
    if ignored_local_doctor_fails:
        add(
            "OK",
            "appleworm-mem",
            "local Tart VM health ignored because data/APPLEWORM_LOCAL_DISABLED is present; M2 runtime doctor remains authoritative",
        )
    doc_incomplete = doctor_probe_incomplete(doc_rc, doc_fails, doc_out)
    doc_fail = (not doc_incomplete) and (doc_rc != 0 or bool(doc_fails))
    doc_warns = augment_doctor_warn_lines(doctor_warn_lines(doc_out))
    if doc_fail:
        shown = doc_fails[:8] if doc_fails else ["doctor exit %d" % doc_rc]
        suffix = "" if len(doc_fails) <= len(shown) else "; ... %d more" % (len(doc_fails) - len(shown))
        add("CRIT", "appleworm-mem", "doctor FAIL: " + "; ".join(shown) + suffix)
    elif doc_incomplete:
        add(
            "WARN",
            "appleworm-mem",
            "doctor probe %s (transient-infra); no failed check observed, "
            "so this is not doctor FAIL" % doctor_probe_reason(doc_rc, doc_fails, doc_out),
        )
    elif doc_warns:
        shown = doc_warns[:8]
        suffix = "" if len(doc_warns) <= len(shown) else "; ... %d more" % (len(doc_warns) - len(shown))
        add("WARN", "appleworm-mem", "doctor WARN: " + "; ".join(shown) + suffix)
    else:
        add("OK", "appleworm-mem", "doctor OK")
    obsolete_skill_commands = obsolete_skill_command_findings(ROOT)
    if obsolete_skill_commands:
        add("CRIT", "skill-command-contract", "; ".join(obsolete_skill_commands[:8]))
    else:
        add("OK", "skill-command-contract", "skill command forms are current")
    wall_record_issues = known_walls_record_findings(ROOT)
    if wall_record_issues:
        add("WARN", "wall-record-completeness", "; ".join(wall_record_issues[:8]))
    else:
        add("OK", "wall-record-completeness", "every 'REFUTED <date>' wall bullet carries fields (b) and (d)")

    hardcoded_submission_paths = hardcoded_submission_path_findings(ROOT)
    if hardcoded_submission_paths:
        suffix = "" if len(hardcoded_submission_paths) <= 8 else "; ... %d more" % (len(hardcoded_submission_paths) - 8)
        add("WARN", "hardcoded-submission-paths", "control-plane source hardcodes concrete submission IDs instead of deriving them from current queue/status ledgers: " + "; ".join(hardcoded_submission_paths[:8]) + suffix)
    else:
        add("OK", "hardcoded-submission-paths", "control-plane source has no concrete submission IDs outside tests/comments")

    repo_root_vaddr_pollution = repo_root_vaddr_file_pollution_findings(ROOT)
    if repo_root_vaddr_pollution:
        add("WARN", "repo-root-vaddr-file-pollution", "; ".join(repo_root_vaddr_pollution[:4]))
    else:
        add("OK", "repo-root-vaddr-file-pollution", "no excessive zero-byte repo-root vaddr files")

    broken_md = check_markdown_links()
    if broken_md:
        add("WARN", "doc-links", "broken internal Markdown links: " + "; ".join(broken_md[:8]))
    else:
        add("OK", "doc-links", "internal Markdown links valid")

    nonexec_scripts = shell_script_exec_bit_findings(ROOT)
    if nonexec_scripts:
        suffix = "" if len(nonexec_scripts) <= 8 else "; ... %d more" % (len(nonexec_scripts) - 8)
        add("WARN", "script-exec-bit", "tracked shell scripts declare a shebang but are not executable (invoking them by path yields exit 126): " + "; ".join(nonexec_scripts[:8]) + suffix)
    else:
        add("OK", "script-exec-bit", "every tracked shebang script is mode 100755")

    parser_audit_gaps = parser_audit_completeness_findings(ROOT)
    if parser_audit_gaps:
        suffix = "" if len(parser_audit_gaps) <= 8 else "; ... %d more" % (len(parser_audit_gaps) - 8)
        add("WARN", "parser-audit-completeness", "; ".join(parser_audit_gaps[:8]) + suffix)
    else:
        add("OK", "parser-audit-completeness", "parser switch audit blocks enumerate fixed-width disassembly arms")

    parser_coverage_gaps = parser_coverage_audit_findings(ROOT)
    if parser_coverage_gaps:
        suffix = "" if len(parser_coverage_gaps) <= 8 else "; ... %d more" % (len(parser_coverage_gaps) - 8)
        add("WARN", "parser-audit-coverage", "; ".join(parser_coverage_gaps[:8]) + suffix)
    else:
        add("OK", "parser-audit-coverage", "parser coverage audit blocks are structurally valid")

    level, key, detail = parser_audit_backlog_health(ROOT)
    add(level, key, detail)

    level, key, detail = spotlight_importer_coverage_health(ROOT)
    add(level, key, detail)
    level, key, detail = quicklook_handler_coverage_health(ROOT)
    add(level, key, detail)

    level, key, detail = apple_cve_miss_review_health()
    add(level, key, detail)
    level, key, detail, action = apple_cve_prescribed_fix_rot_findings()
    add(level, key, detail, action)
    # Reward-loop-open: the system's #1 health question is "is my realized-payout
    # signal live?" -- there was no such check, so a frozen verdict ledger read green
    # while the fleet optimized blind proxies (operator goal 2026-11-11).
    level, key, detail, action = reward_loop_open_findings()
    add(level, key, detail, action)
    # The false-green obligation gate re-validates every completed row (a git
    # cat-file per evidence commit), so it is interval-gated like the sibling
    # Apple-CVE actuators rather than run on every 15-minute tick.
    if now() - int(st.get("miss_review_obligation_ts", 0) or 0) >= MISS_REVIEW_ACTUATOR_INTERVAL_SEC:
        level, key, detail, action = apple_cve_miss_review_obligation_findings()
        add(level, key, detail, action)
        # Companion DARK-PRODUCER check: the false-green obligation gate above only
        # measures COMPLETED rows, so a producer that bound 0 of N parked obligations
        # read green while every row sat in-progress (0 bound of 4176 on 2026-10-28).
        # It reuses the payload the call above just stashed -- no second audit run.
        dlevel, dkey, ddetail = apple_cve_dark_producer_finding(_LAST_APPLE_CVE_OBLIGATION_PAYLOAD)
        add(dlevel, dkey, ddetail)
        st["miss_review_obligation_ts"] = now()
    level, key, detail = recent_overseer_report_health()
    add(level, key, detail)

    # PHANTOM REWARD ROWS: a gating dry-run that banked a live `observe -outcome leaked` plants a
    # loopback finding whose only side-effect is a token the harness made itself. The prior fix
    # (b5020e4) forbids the illegal probe procedurally; this check catches any that slip through so a
    # phantom no longer sits undetected inflating reward. operator-gated (only a human prunes the ledger).
    ph_n = phantom_finding_rows()
    if ph_n:
        add("WARN", "phantom-rows",
            "operator-prune phantom reward rows: %d self-planted loopback finding(s) in "
            "data/learning/findings.jsonl (gatecheck-sibling-noop / overseer-verify-inline). Root cause "
            "b5020e4: a gating dry-run banked a live `observe -outcome leaked`. Prune the rows and confirm "
            "no submissions/ package cites the marker." % ph_n)

    # PUSH HEALTH: a dropped remote or broken auth silently turns auto-commit/push into local-only,
    # so the m2 line forks from GitHub unnoticed (exactly what happened: a 44/20-commit divergence
    # while pushes were silently failing). Catch no-remote, unreachable-remote (auth), and unpushed pileup.
    remotes = [r.strip() for r in sh("cd %s && git remote 2>/dev/null" % ROOT).splitlines() if r.strip()]
    rem = "origin" if "origin" in remotes else (remotes[0] if remotes else "")
    if not rem:
        add("WARN", "push", "no git remote configured -> auto-push is LOCAL-ONLY; the line will fork from GitHub")
    else:
        url = sh("cd %s && git remote get-url %s 2>/dev/null" % (ROOT, rem))
        # Probe the actual M2 origin only. APPLEWORM pushes to GitHub from the M2 over
        # SSH with its deploy key; HTTPS success elsewhere must not mask broken SSH.
        probe = url or rem
        reach = sh("cd %s && GIT_TERMINAL_PROMPT=0 git ls-remote %s HEAD >/dev/null 2>&1 && echo OK || echo FAIL" % (ROOT, shell_quote(probe)), timeout=20)
        branch = normalize_probe_branch(sh("cd %s && git branch --show-current 2>/dev/null" % ROOT))
        audit_ref = "refs/remotes/appleworm-audit/%s" % re.sub(r"[^A-Za-z0-9._/-]", "_", branch)
        fetch = "FAIL"
        if reach == "OK":
                fetch = sh("cd %s && GIT_TERMINAL_PROMPT=0 git fetch -q %s +%s:%s >/dev/null 2>&1 && echo OK || echo FAIL" %
                           (ROOT, shell_quote(probe), shell_quote(branch), shell_quote(audit_ref)), timeout=30)
        unpushed_ref = audit_ref if fetch == "OK" else "%s/%s" % (rem, branch)
        unpushed = sh("cd %s && git rev-list --count %s..HEAD 2>/dev/null" % (ROOT, unpushed_ref))
        push_dry_run = "SKIP"
        if reach == "OK" and unpushed.strip().isdigit() and int(unpushed.strip()) > 0:
            push_dry_run = sh("cd %s && GIT_TERMINAL_PROMPT=0 git push --dry-run -q %s HEAD:%s >/dev/null 2>&1 && echo OK || echo FAIL" %
                              (ROOT, shell_quote(probe), shell_quote(branch)), timeout=30)
            if PUSH_AUTORELAY:
                relay_result = run_git_push_relay(rem, branch)
                if relay_result == "OK":
                    if reach == "OK":
                        fetch = sh("cd %s && GIT_TERMINAL_PROMPT=0 git fetch -q %s +%s:%s >/dev/null 2>&1 && echo OK || echo FAIL" %
                                   (ROOT, shell_quote(probe), shell_quote(branch), shell_quote(audit_ref)), timeout=30)
                    unpushed_ref = audit_ref if fetch == "OK" else "%s/%s" % (rem, branch)
                    unpushed = sh("cd %s && git rev-list --count %s..HEAD 2>/dev/null" % (ROOT, shell_quote(unpushed_ref)))
                    push_dry_run = "SKIP"
                else:
                    push_dry_run = "RELAY_%s" % relay_result
        head = sh("cd %s && git rev-parse HEAD 2>/dev/null" % ROOT)
        relay_head = sh("cd %s && git rev-parse --verify %s 2>/dev/null" % (ROOT, shell_quote(audit_ref)))
        dirty = bool(sh("cd %s && git status --porcelain --untracked-files=no 2>/dev/null" % ROOT).strip())
        push_unpushed_state, unpushed_age_sec = update_push_unpushed_state(
            st.get("push_unpushed"), branch, unpushed, head, now()
        )
        level, key, detail = classify_push_health(
            url, rem, branch, reach, fetch, unpushed, probe,
            relay_synced=bool(head and relay_head and head == relay_head),
            dirty=dirty,
            push_dry_run=push_dry_run,
            push_grace_sec=PUSH_WARN_GRACE_SEC,
            unpushed_age_sec=unpushed_age_sec,
            local_disabled=locally_disabled,
        )
        add(level, key, detail)

    # ---- C. exploration / frame ----
    cov = coverage_count()
    cov_activity_unix = coverage_activity_unix()
    prev_cov = st.get("coverage", -1)
    prev_cov_activity_unix = int(st.get("coverage_activity_unix", 0) or 0)
    cov_flat = st.get("coverage_flat", 0)
    cov_flat, level, detail = classify_exploration_health(
        prev_cov, cov, cov_flat, runner, recent_hunt_digest_status(),
        recovery_available=coverage_recovery_available(),
        previous_activity_unix=prev_cov_activity_unix,
        activity_unix=cov_activity_unix)
    exploration_code = exploration_finding_code(level, cov_flat)
    add(level, "exploration", detail, exploration_code, {"coverage_cells": cov, "flat_ticks": cov_flat})
    coverage_flat_stalled = exploration_code == "coverage-flat"

    lf = last_finding_unix()
    fin_age_h = (now() - lf) / 3600.0 if lf else 1e9
    last_frame_focus = int(st.get("frame_focus_ts", 0) or 0)
    frame_focus_cooling = last_frame_focus > 0 and now() - last_frame_focus < FRAME_FOCUS_INTERVAL_SEC
    frame_stale = frame_is_stale(fin_age_h, frame_focus_cooling)
    if frame_stale:
        add("CRIT", "frame", "no new finding in %.0fh => QUESTION THE FRAME (approach/target/methodology)" % fin_age_h)
    elif frame_focus_cooling and fin_age_h > FRAME_STALE_H:
        add("OK", "frame", "frame focus rotated %.0fm ago; watching for new coverage before paging again" % ((now() - last_frame_focus) / 60.0))
    else:
        add("OK", "frame", "last finding %.0fh ago" % fin_age_h)

    # ---- D. methodology / out-of-sandbox ----
    focus = read_focus()
    if focus.lower() in ("memory-corruption", "memcorrupt", "memory") or focus in FRAME_FOCUS_SEQUENCE:
        add("OK", "focus", "focus=%s (high-payout frame intervention)" % focus)
    elif focus not in ("all", "full", "spread", ""):
        add("WARN", "focus", "data/focus.json pinned to %r (narrow; productive classes may be excluded)" % focus)
    else:
        add("OK", "focus", "focus=%s (broad)" % focus)
    _mem_last = memcorrupt_last_hunted_unix()
    _mem_age_h = (now() - _mem_last) / 3600.0 if _mem_last else 1e9
    if _mem_age_h > CLASS_STARVE_H:
        if focus_covers_memory_corruption(focus):
            add("OK", "class-coverage", "memcorrupt stale %.0fh but current focus=%s covers memory-corruption; next hunter cycle owns coverage" % (_mem_age_h, focus))
        else:
            add("WARN", "class-coverage", "memory-corruption category not hunted in %.0fh (>%dh) -- the highest payout tier ($250K+) is starving; verify the focus rotation reaches the prefer-memory frame and is not stuck" % (_mem_age_h, CLASS_STARVE_H))
    else:
        add("OK", "class-coverage", "memcorrupt hunted %.0fh ago" % _mem_age_h)

    # ---- self-improvement MEASURABILITY (the structural blind spot the operator called out) ----
    # An intervention recorded with an empty -scope is scored against the whole-fleet mean, so
    # `effect` reads NO-HELP by construction and the loop cannot learn from its own changes. For
    # weeks every intervention was global-scoped and every one read NO-HELP; nothing detected that
    # the self-improvement was structurally unmeasurable. This check makes that blindness a defect.
    mem_bin = os.path.join(ROOT, "bin", "appleworm-mem")
    eff = sh("%s effect 2>/dev/null" % mem_bin) if os.path.exists(mem_bin) else ""
    iv_lines = [l for l in (eff or "").splitlines() if "->" in l and "scope=" in l]
    if len(iv_lines) >= 4:
        recent = iv_lines[-14:]
        globalish = [l for l in recent if "scope=global" in l]
        if len(globalish) * 2 >= len(recent):
            add("WARN", "intervene-scope",
                "%d/%d recent interventions are global-scoped -> effect uncomputable (NO-HELP by construction, the self-improvement blind spot); record 'appleworm-mem intervene -scope <win-class/surface>' so changes are causally measured" % (len(globalish), len(recent)))
        else:
            add("OK", "intervene-scope", "recent interventions carry a scope (self-improvement effect is causal)")

    # GOAL-DIRECTED METHODOLOGY AUDIT. The goal is maximum payout. From that, the top-payout target
    # classes and their gold-standard methods are FIXED knowledge, not something to rediscover each
    # cycle. The improver was blind to this: it never reasoned "WebKit/JSC is S-tier ($250k+),
    # coverage-guided Fuzzilli is THE method, it is not running -> highest-leverage gap" (Fuzzilli sat
    # broken+unused for weeks). This audit encodes payout -> target -> method and flags every target
    # whose gold-standard method is NOT wired into the loop. (target, method, loop-detector-regex)
    # A method counts as ACTIVE only if a REAL running driver records its key in data/active_methods.json
    # (or a matching fuzzer process is live). We do NOT grep the loop source for the word "fuzzilli":
    # the prompt instructions mention these tool names, which would falsely satisfy a word-grep (it did
    # exactly that and produced a false "recovered"). Provenance must come from a live driver, not prose.
    actions = []
    jackalope_stage_needed = False
    level, key, detail, jackalope_stage_needed = managed_campaign_health()
    add(level, key, detail)
    level, key, detail = resource_guard_health()
    add(level, key, detail)
    campaign_spec = read_json_file(os.path.join(ROOT, "config", "campaigns", "%s.json" % JACKALOPE_CAMPAIGN_ID)) or {}
    campaign_active = managed_campaign_active(campaign_spec) if campaign_spec else False
    level, key, detail = campaign_metrics_health(JACKALOPE_CAMPAIGN_ID, campaign_spec, campaign_active)
    add(level, key, detail)
    level, key, detail = campaign_hygiene_health(JACKALOPE_CAMPAIGN_ID, campaign_spec, campaign_active, st, actions)
    add(level, key, detail)

    active, stale_active = active_method_keys()
    for key in stale_active[:4]:
        add("WARN", "method-marker:" + key, "stale or incomplete data/active_methods.json marker ignored; refresh JSON entry with method, ts, pid, mapped_leaf, seed_contract, and coverage_target from the live driver")
    for level, key, detail in method_health_rows(active, st, actions):
        add(level, key, detail)
    jstats = jackalope_stats()
    jexecs = jstats.get("execs")
    prev_jexecs = st.get("jackalope_execs")
    jackalope_stalled = False
    if proc_running_re(r"(jackalope/build/fuzzer|jackalope-m2/fuzzer|TinyInst|afl-fuzz.* -O)") and jexecs is not None:
        jspeed = jstats.get("execs_s")
        jhangs = jstats.get("hangs") or 0
        junique = jstats.get("unique") or 0
        flat = prev_jexecs is not None and jexecs <= prev_jexecs
        hang_ratio = float(jhangs) / float(jexecs) if jexecs > 0 else 0.0
        if flat and (jspeed is None or jspeed <= 0.01):
            jackalope_stalled = hang_ratio >= 0.5
            add("CRIT" if hang_ratio >= 0.5 else "WARN", "jackalope-progress",
                "Jackalope active but not progressing: execs=%d prev=%d execs/s=%s hangs=%d unique=%d; fix harness/corpus/timeout before trusting parser coverage" %
                (jexecs, prev_jexecs, "?" if jspeed is None else "%.2f" % jspeed, jhangs, junique))
        else:
            add("OK", "jackalope-progress",
                "Jackalope execs=%d execs/s=%s hangs=%d unique=%d" %
                (jexecs, "?" if jspeed is None else "%.2f" % jspeed, jhangs, junique))

    # Fuzzilli JSC crashes (m2 standing fuzzer): HIGH-VALUE (potential S-tier RCE). Surface NEW ones loudly.
    # Count only regular crash files at the top level. `ls | wc -l` miscounts the `duplicates/` SUBDIR as a crash:
    # on 2026-06-27 crashes/ held only duplicates/ (1 dir) -> a fz_crashes state reset made the tick fire
    # "1 NEW Fuzzilli JSC crash" while fuzzilli.log said "Crashes Found: 0". -type f -maxdepth 1 keeps empty == 0.
    fzc = sh("find %s -maxdepth 1 -type f 2>/dev/null | wc -l" % shlex.quote(os.path.expanduser("~/fuzzilli-m2/storage/crashes")))
    nfz = int(fzc.strip()) if fzc.strip().isdigit() else 0
    prev_fz = st.get("fz_crashes", 0)
    if nfz > prev_fz:
        add("CRIT", "fuzzilli-crash", "%d NEW Fuzzilli JSC crash(es) in ~/fuzzilli-m2/storage/crashes -> triage + minimize + reproduce on shipping JSC (potential S-tier RCE)" % (nfz - prev_fz))
    elif nfz > 0:
        add("OK", "fuzzilli-crash", "%d JSC crashes in corpus (no new since last tick)" % nfz)

    # ---- autonomous frame-question action: broaden focus on stagnation ----
    if stale_codex and CODEX_CHILD_AUTOFIX:
        killed = []
        for r in stale_codex:
            if kill_process_group(r["pgid"]):
                killed.append("pid=%d pgid=%d age=%dm" % (r["pid"], r["pgid"], r["age"] // 60))
        if killed:
            actions.append("over-age Codex child => killed process group(s): " + ", ".join(killed[:4]))
    if (jackalope_stage_needed or jackalope_stalled) and JACKALOPE_AUTOFIX and not jackalope_campaign_retired():
        last_fix = int(st.get("jackalope_autofix_ts", 0) or 0)
        if now() - last_fix >= JACKALOPE_AUTOFIX_INTERVAL_SEC:
            ok, detail = restage_managed_jackalope("micro")
            actions.append(
                "managed jackalope %s %s"
                % ("restaged/restarted" if ok else "restage attempted", detail)
            )
            st["jackalope_autofix_ts"] = now()
    _last_frame_focus = int(st.get("frame_focus_ts", 0) or 0)
    _frame_max_hold_sec = int(env_float("APPLEWORM_FRAME_MAX_HOLD_SEC", 6 * 3600))
    _frame_held = (now() - _last_frame_focus) if _last_frame_focus else _frame_max_hold_sec
    # Round-robin backstop: rotating ONLY on 48h finding-staleness let a frame producing a drip of
    # (even rejected) findings pin the focus for days (frame 0 stuck 98h), starving every other
    # payout frame incl. the memcorrupt/prefer-memory frame. Rotate on staleness OR after a max
    # hold so every frame gets its ~25% share. Sustained coverage-flat also rotates immediately
    # instead of merely emitting a recovery row while the same frame keeps running; the 30-min
    # inner gate still prevents flapping.
    if should_rotate_frame_focus(frame_stale, coverage_flat_stalled, _frame_held, _frame_max_hold_sec):
        last_frame_focus = _last_frame_focus
        if now() - last_frame_focus >= FRAME_FOCUS_INTERVAL_SEC:
            # NB: st.get(...) or -1 is WRONG here -- frame_focus_idx==0 is a VALID index but 0 is
            # falsy, so (0 or -1)==-1 pinned the rotation on frame 0 forever (focus stuck 98h,
            # starving every non-frame-0 class incl. memcorrupt). Convert defensively without the or.
            _cur_idx = st.get("frame_focus_idx", -1)
            try:
                _cur_idx = int(_cur_idx)
            except (TypeError, ValueError):
                _cur_idx = -1
            idx, new_focus, _held_mem = frame_rotation_target(_cur_idx, _mem_age_h)
            try:
                write_focus(new_focus, "self-audit frame rotation")
                focus = new_focus
                st["frame_focus_ts"] = now()
                st["frame_focus_idx"] = idx
                if _held_mem:
                    actions.append("focus rotation HELD on prefer-memory (memcorrupt starved %.0fh > %dh, $250K tier)" % (_mem_age_h, CLASS_STARVE_H))
                else:
                    actions.append("focus rotated (stale=%s coverage_flat=%s held=%.0fh) => data/focus.json focus=%s; round-robin so every payout frame incl. memcorrupt gets airtime" % (frame_stale, coverage_flat_stalled, _frame_held / 3600.0, new_focus))
            except Exception as e:
                actions.append("frame-stale => focus rotation failed: %s" % e)

    # ---- quarantine housekeeping ----
    # Autonomously resolve quarantined packages that explicitly duplicate a sent/suppressed canonical.
    # This keeps the quarantine backlog from hiding already-submitted work and prevents re-triage of
    # duplicates. Recoverable quarantines (bijective-evidence-mapping etc.) remain for repair items.
    if not locally_disabled:
        qr = run_quarantine_reconcile()
        if qr:
            actions.append(qr)

    # ---- ignored/crash audit housekeeping ----
    # A finding that is already an OPEN escalation re-trips the ignored-submission and crash-corpus
    # doctor WARNs every cycle it is re-observed (same tracked bug, held for conversion). These typed
    # reconcilers acknowledge it off the escalation ledger so the suspicious queue stays on genuinely
    # new findings, without a human `ignored-audit record` / `crash-audit record` each cycle.
    if not locally_disabled:
        for sub, label in (("ignored-audit", "ignored-audit"), ("crash-audit", "crash-audit")):
            ar = run_audit_autoresolve(sub, label)
            if ar:
                actions.append(ar)

    # ---- Apple advisory ingest freshness ----
    # The feed itself must be checked, not just whether ingested rows rot: a dead
    # `apple-cves sync` hides entire CVE families from the variant lane silently.
    level, key, detail, freshness_action = apple_advisory_ingest_freshness()
    add(level, key, detail)
    if freshness_action:
        actions.append(freshness_action)

    level, key, detail, target_action = variant_target_coverage()
    add(level, key, detail)
    if target_action:
        actions.append(target_action)

    # A staging lane that stopped on a disk/memory floor reports OK to variant-autostage.sh but
    # produces nothing; without this check the whole variant arm can be dark for weeks.
    level, key, detail, blocked_action, blocked_meta = variant_stage_blocked()
    add(level, key, detail, "", blocked_meta)
    if blocked_action:
        actions.append(blocked_action)

    level, key, detail, demand_action, demand_meta = variant_demand_missing_builds()
    add(level, key, detail, demand_action, demand_meta)
    if demand_action:
        actions.append(demand_action)

    level, key, detail, victim_action = tart_victim_demand_blocked()
    add(level, key, detail)
    if victim_action:
        actions.append(victim_action)

    # ---- apple-cves uncertified-diff repair (actuator for a detect-only alert) ----
    # A `diffed` row whose artifact no longer certifies it reads as COVERED. The audit has
    # always DETECTED that; nothing ever ran the repair, so the rows stayed false-covered and
    # the pipeline alert reprinted every pass. Run the repair here, ahead of the needs-diff
    # enforcer, so a demoted row is re-queued in the SAME pass.
    if not locally_disabled:
        last_uncert = int(st.get("uncertified_diff_actuator_ts", 0) or 0)
        if now() - last_uncert >= UNCERTIFIED_DIFF_ACTUATOR_INTERVAL_SEC:
            level, key, detail, uncert_action = run_uncertified_diff_actuator(timeout=UNCERTIFIED_DIFF_ACTUATOR_TIMEOUT_SEC)
            add(level, key, detail)
            if uncert_action:
                actions.append(uncert_action)
            st["uncertified_diff_actuator_ts"] = now()

        # Deterministic Apple CVE miss-review backlog: close groups whose status
        # already answers the retrospective question (covered/dead/diffed or
        # environmental/infra blockers). Run hourly like the uncertified-diff
        # actuator so real gaps stay visible while deterministic debt drains.
        last_miss_review = int(st.get("miss_review_actuator_ts", 0) or 0)
        if now() - last_miss_review >= MISS_REVIEW_ACTUATOR_INTERVAL_SEC:
            level, key, detail, miss_review_action = run_apple_cve_miss_review_actuator(timeout=MISS_REVIEW_ACTUATOR_TIMEOUT_SEC)
            add(level, key, detail)
            if miss_review_action:
                actions.append(miss_review_action)
            st["miss_review_actuator_ts"] = now()

    # AGENTS.md: a lead with status=needs-diff is a deferred action item, not a wall. High-signal
    # cues (priority >= 90) must be promoted to queued-diff; lower-priority ones deferred with a
    # build-bounded reason. Run at most once per NEEDS_DIFF_ENFORCER_INTERVAL_SEC.
    last_enforcer = int(st.get("needs_diff_enforcer_ts", 0) or 0)
    if now() - last_enforcer >= NEEDS_DIFF_ENFORCER_INTERVAL_SEC:
        for level, key, detail, enforcer_action in run_needs_diff_timeout_enforcer():
            add(level, key, detail)
            if enforcer_action:
                actions.append(enforcer_action)
        st["needs_diff_enforcer_ts"] = now()

    # AGENTS.md "set up to find these going back versions": offline byte-signature incomplete-fix
    # back-version scan over cached kernelcaches. Non-hunt-path; slow interval.
    last_ifs = int(st.get("incomplete_fix_scan_ts", 0) or 0)
    if now() - last_ifs >= INCOMPLETE_FIX_SCAN_INTERVAL_SEC:
        ifs_level, ifs_key, ifs_detail, ifs_action = run_incomplete_fix_scan_enforcer()
        add(ifs_level, ifs_key, ifs_detail)
        if ifs_action:
            actions.append(ifs_action)
        st["incomplete_fix_scan_ts"] = now()

    # AGENTS.md "going back versions": complementary new-helper / reverted-guard back-version
    # scan (a dropped security helper the byte-sig "module grew" feed misses). Non-hunt-path; daily.
    last_nhr = int(st.get("new_helper_revert_scan_ts", 0) or 0)
    if now() - last_nhr >= NEW_HELPER_REVERT_ENFORCER_INTERVAL_SEC:
        nhr_level, nhr_key, nhr_detail, nhr_action = run_new_helper_revert_enforcer()
        add(nhr_level, nhr_key, nhr_detail)
        if nhr_action:
            actions.append(nhr_action)
        st["new_helper_revert_scan_ts"] = now()

    # Research-intel discovery: poll the external feed sources (including GitHub repository
    # search) and append new cues. Run at most once per RESEARCH_INTEL_FEED_INTERVAL_SEC.
    last_feed = int(st.get("research_intel_feed_ts", 0) or 0)
    if now() - last_feed >= RESEARCH_INTEL_FEED_INTERVAL_SEC:
        feed_level, feed_key, feed_detail, feed_action = run_research_intel_feed_ingest()
        add(feed_level, feed_key, feed_detail)
        if feed_action:
            actions.append(feed_action)
        st["research_intel_feed_ts"] = now()

    # Research-intel PROJECTION: reproject the local CVE store into the manifest. Separate
    # cadence from the network feed poll above because this is the only lane that keeps the
    # derived manifest honest against cve.db, and it is local + cheap. Run at most once per
    # RESEARCH_INTEL_APPLE_CVES_PROJECTION_INTERVAL_SEC.
    last_projection = int(st.get("research_intel_apple_cves_projection_ts", 0) or 0)
    if now() - last_projection >= RESEARCH_INTEL_APPLE_CVES_PROJECTION_INTERVAL_SEC:
        proj_level, proj_key, proj_detail, proj_action = run_research_intel_apple_cves_projection()
        add(proj_level, proj_key, proj_detail)
        if proj_action:
            actions.append(proj_action)
        st["research_intel_apple_cves_projection_ts"] = now()

    # ---- package hold timeout enforcement ----
    # AGENTS.md (Deferred concrete primitives rot): a hold with no expiry is how a complete,
    # Gate-0-satisfied package sits unshipped. Run at most once per interval.
    last_hold_enforcer = int(st.get("package_hold_enforcer_ts", 0) or 0)
    if now() - last_hold_enforcer >= PACKAGE_HOLD_ENFORCER_INTERVAL_SEC:
        hold_level, hold_key, hold_detail, hold_action = run_package_hold_timeout_enforcer()
        add(hold_level, hold_key, hold_detail)
        if hold_action:
            actions.append(hold_action)
        st["package_hold_enforcer_ts"] = now()

        # ---- escalation resource-park rot ----
        # AGENTS.md (Deferred concrete primitives rot) + the module docstring blind spot:
        # resource-parked escalations rot because the autonomous filter removes them and
        # nothing re-leases them. Surface it when the host capability is back. Read-only.
        last_rot_enforcer = int(st.get("escalation_rot_enforcer_ts", 0) or 0)
        if now() - last_rot_enforcer >= ESCALATION_ROT_ENFORCER_INTERVAL_SEC:
            rot_level, rot_key, rot_detail, rot_action = run_escalation_resource_rot_audit()
            add(rot_level, rot_key, rot_detail)
            if rot_action:
                actions.append(rot_action)
            # Same cadence, same read of the same ledger: a stuck-duration signal distinct
            # from the snapshot-only "correctly parked" the check above reports every time.
            stale_level, stale_key, stale_detail, stale_action = run_escalation_capability_stale_audit()
            add(stale_level, stale_key, stale_detail)
            if stale_action:
                actions.append(stale_action)
            st["escalation_rot_enforcer_ts"] = now()

        # ---- false-positive suppression health (codegen-phantom anchoring) ----
        # The overseer was blind to unanchored codegen-phantoms that suppress nothing and
        # re-fire every build; surface it as a structured finding it can act on.
        fps_level, fps_key, fps_detail, fps_action = check_false_positive_suppression_health()
        add(fps_level, fps_key, fps_detail)
        if fps_action:
            actions.append(fps_action)

    # ---- lead-selection lane reach ----
    # Cross-stage queue check: rows and escalations can look healthy while the hunter's lane
    # gating never reaches them; selection_lanes on provider_call events make that visible.
    ls_level, ls_key, ls_detail, ls_action = check_lead_selection()
    add(ls_level, ls_key, ls_detail)
    if ls_action:
        actions.append(ls_action)

    # ---- silent-outage detectors: real hunter call outcomes, launchd loaded-env drift, scrub placeholders ----
    for _chk in (check_headroom_proxy_upstream, check_hunter_provider_calls, check_launchd_env_drift, check_launchd_job_failures, check_runtime_placeholder_paths):
        try:
            so_level, so_key, so_detail, so_action = _chk()
        except Exception as e:
            so_level, so_key, so_detail, so_action = "OK", _chk.__name__.replace("check_", "").replace("_", "-"), "check errored: %s" % e, ""
        add(so_level, so_key, so_detail)
        if so_action:
            actions.append(so_action)

    # Host disk census (2026-10-17): the reaper reclaims APPLEWORM-owned waste outside the variant caches; this surfaces what it
    # could not do and routes a held package that pins an idle Tart guest.
    hd_level, hd_key, hd_detail, hd_action = check_host_disk_census()
    add(hd_level, hd_key, hd_detail)
    if hd_action:
        actions.append(hd_action)

    # Shipping-blocker census: aggregate held packages by typed blocker category so the long
    # no-SENT stall is legible and the autonomously-actionable subset gets routed.
    sb_level, sb_key, sb_detail, sb_action = check_shipping_blockers()
    add(sb_level, sb_key, sb_detail)
    if sb_action:
        actions.append(sb_action)
    # Self-heal an unsatisfiable typed lab requirement (a build no Tart base can ever be staged for) on the
    # same cadence as the census; the sweep is idempotent and typed (cmd/appleworm-mem package-status -sweep-unstageable).
    us_level, us_key, us_detail, us_action = check_unstageable_base_sweep()
    add(us_level, us_key, us_detail)
    if us_action:
        actions.append(us_action)
    # Payout loop: sent packages with no recorded Apple verdict. Typed WARN (human-gated, never blocks strict
    # or deploy) whose remediation names `appleworm-mem verdict sync`; the sent-without-verdict count is typed meta.
    pl_level, pl_key, pl_detail, pl_action, pl_meta = check_payout_loop_open()
    add(pl_level, pl_key, pl_detail, meta=pl_meta)
    if pl_action:
        actions.append(pl_action)
    cr_level, cr_key, cr_detail, cr_action, cr_meta = check_claude_refusal_rate()
    add(cr_level, cr_key, cr_detail, meta=cr_meta)
    if cr_action:
        actions.append(cr_action)
    op_level, op_key, op_detail, op_action = check_operator_owned_hold_untyped()
    add(op_level, op_key, op_detail)
    if op_action:
        actions.append(op_action)

    # A skipped or wedged hourly operator review is healthy only while a recent complete run exists.
    # Operator alert channel dark (typed slack_delivery ledger; 2026-12-03..14 went unnoticed).
    on_level, on_key, on_detail, on_action = check_operator_notify_channel()
    add(on_level, on_key, on_detail)
    if on_action:
        actions.append(on_action)
    or_level, or_key, or_detail, or_action = check_operator_review_completion()
    add(or_level, or_key, or_detail)
    if or_action:
        actions.append(or_action)

    # Overseer fixes stranded on side worktrees/branches never reach main (2026-10-17).
    os_level, os_key, os_detail, os_action = check_overseer_stranded_commits()
    add(os_level, os_key, os_detail)
    if os_action:
        actions.append(os_action)

    # ---- submitted-surface recording enforcement ----
    # AGENTS.md (Ledger hygiene): a submitted/sent package that never emitted a
    # surface/submitted event (an out-of-band Apple upload) leaves the arm huntable, so the
    # finding re-ranks at its frozen mean and re-packages under a drifted surface string
    # (OE90000000079, 2026-09-26). Run at most once per interval; it auto-records the missing
    # event keyed on the stable Lead so dedup survives strategy renames.
    last_submrec_enforcer = int(st.get("submitted_surface_enforcer_ts", 0) or 0)
    if now() - last_submrec_enforcer >= SUBMITTED_SURFACE_ENFORCER_INTERVAL_SEC:
        sr_level, sr_key, sr_detail, sr_action = run_submitted_surface_recording_enforcer()
        add(sr_level, sr_key, sr_detail)
        if sr_action:
            actions.append(sr_action)
        st["submitted_surface_enforcer_ts"] = now()

    # ---- chain-loop effect guards (scripts/chain_health_audit.py, 2026-12-14) ----
    # The overseer was blind to the single reason max-payout chains never land:
    # `chain candidates` reports composable_now=0 while proven-tier chains exist (grant_rung
    # starved), and 63 walls sit reopen_now while the reopener is orphaned. No chain-composition
    # check existed here, so the self-improvement pass was never pointed at it. Effect-based
    # (asserts the OUTCOME, not a caller) so indirect wiring can't produce a false OK.
    try:
        _chd = os.path.dirname(os.path.abspath(__file__))
        if _chd not in sys.path:
            sys.path.insert(0, _chd)
        import chain_health_audit as _cha
        for (_cl, _ck, _cd, _ca) in _cha.chain_health_findings():
            add(_cl, _ck, _cd)
            if _ca and _cl != "OK":
                actions.append(_ca)
    except Exception as _che:  # never let a guard failure crash the whole audit
        add("WARN", "chain-health", "chain_health_audit guard failed: %s" % _che, "")

    # ---- persist + report ----
    findings = apply_warn_hysteresis(findings, st)
    crits = [f for f in findings if f[0] in ("CRIT", "FAIL")]
    warns = [f for f in findings if f[0] == "WARN"]

    # one-line summary the prompt injects
    head = "HEALTH %s | cyc %d | cov %d | focus %s | last-find %.0fh" % (
        "CRIT" if crits else ("WARN" if warns else "OK"), cyc, cov, focus, min(fin_age_h, 9999))
    issues = [f"{lvl}:{k} {d}" for (lvl, k, d, _code, *_) in findings if lvl != "OK"]
    summary = head + ("\n" + "\n".join(issues) if issues else "")
    if actions:
        summary += "\nself-audit actions: " + "; ".join(actions)
    try:
        summary_health = "CRIT" if crits else ("WARN" if warns else "OK")
        atomic_write_json(SUMMARY, {
            "version": 1,
            "health": summary_health,
            "head": head,
            "summary_text": summary,
            "cycle": cyc,
            "coverage_cells": cov,
            "focus": focus,
            "last_finding_hours": min(fin_age_h, 9999),
            "findings": [self_audit_finding_to_json(f) for f in findings],
            "actions": actions,
            "nonactionable_crit_keys": list(DEPLOY_NONBLOCKING_CRIT_KEYS),
            "updated_unix": now(),
            "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now())),
        })
    except Exception:
        pass
    # Structured findings for the overseer to route by level+key (hard rule: structured signals,
    # not regexing the summary prose). Mirrors the text summary; one {level,key,detail} per finding.
    try:
        _fj = os.path.join(os.path.dirname(SUMMARY), "self_audit_findings.json")
        json.dump([self_audit_finding_to_json(f) for f in findings], open(_fj, "w"), indent=2)
    except Exception:
        pass

    log(head + (" || " + " | ".join(issues) if issues else "") + (" || " + "; ".join(actions) if actions else ""))

    # Slack gating: alert on a check that is CRIT/WARN NOW but was OK/absent last tick (transition),
    # plus any non-repeating action taken. No spam on sustained state.
    prev_alert = set(st.get("alert_keys", []))
    prev2_alert = set(st.get("alert_keys_prev", []))
    # A deploy restart can briefly make runtime liveness/doctor checks fail while
    # deploy-m2.sh is still running its own post-restart doctor gate. Suppress only
    # Slack transitions here; self-audit still runs doctor and writes summary/logs.
    # Same authority the liveness findings above used, so Slack can never suppress an
    # alert this run still published as CRIT (or vice versa).
    suppress_runtime_health = maintenance_window_active
    maintenance_suppress_detail = maintenance_window_detail
    suppressed_alert_keys = {"runner", "overseer", "appleworm-mem"} if suppress_runtime_health else set()
    if suppressed_alert_keys:
        log("suppressing runtime-health Slack during maintenance restart: " + maintenance_suppress_detail)
    new_alerts, slack_actions, recovered, effective_cur_alert = self_audit_slack_plan(
        prev_alert, findings, actions, fin_age_h, suppressed_alert_keys, prev2_alert)
    active_alerts = [
        (lvl, k, d) for (lvl, k, d, _code, *_) in findings
        if lvl in SELF_AUDIT_PROBLEM_LEVELS
        and (k in effective_cur_alert or (lvl == "WARN" and k in suppressed_alert_keys))
        and self_audit_slack_visible_key(k)
    ]
    postable_active_alerts = [
        (lvl, k, d) for (lvl, k, d) in active_alerts
        if k not in suppressed_alert_keys
    ]
    alert_fingerprint_slack_ts = st.get("alert_fingerprint_slack_ts", {})
    due_alerts, alert_fingerprint_slack_ts = self_audit_due_alerts(postable_active_alerts, alert_fingerprint_slack_ts, now())
    alert_fingerprint_slack_ts = self_audit_seed_seen_alerts(active_alerts, alert_fingerprint_slack_ts, now())
    alert_recovery_active = self_audit_recovery_active_records(postable_active_alerts, now())
    alert_recovery_slack_ts = st.get("alert_recovery_slack_ts", {})
    due_recoveries, alert_recovery_slack_ts = self_audit_due_recoveries(
        st.get("alert_recovery_active", {}),
        alert_recovery_active,
        alert_recovery_slack_ts,
        now(),
        suppressed_alert_keys,
    )
    flap_lines, flap_events, flap_slack_ts = self_audit_flap_lines(st, new_alerts, recovered, now())
    if due_alerts or slack_actions:
        lines = [self_audit_alert_line(lvl, k, d) for (lvl, k, d) in due_alerts]
        package_context = package_status_context()
        if package_context:
            lines.append(package_context)
        if slack_actions:
            lines += [self_audit_action_line(a) for a in slack_actions]
        if slack(":stethoscope: APPLEWORM self-audit\n" + "\n".join(lines)):
            alert_fingerprint_slack_ts = self_audit_mark_alerts_posted(
                due_alerts, alert_fingerprint_slack_ts, now())
    for _fp, line in due_recoveries:
        if slack(line):
            alert_recovery_slack_ts = self_audit_mark_recoveries_posted(
                [(_fp, line)], alert_recovery_slack_ts, now())
    for line in flap_lines:
        slack(line)

    _state_out = {
        "ts": now(), "cycle": cyc, "cycle_stall": stall, "coverage": cov,
        "coverage_activity_unix": cov_activity_unix, "coverage_flat": cov_flat,
        "last_finding_unix": lf, "alert_keys": sorted(effective_cur_alert),
        "alert_keys_prev": sorted(prev_alert), "fz_crashes": nfz,
        "jackalope_execs": jstats.get("execs"),
        "jackalope_autofix_ts": st.get("jackalope_autofix_ts", 0),
        "needs_diff_enforcer_ts": st.get("needs_diff_enforcer_ts", 0),
        "research_intel_feed_ts": st.get("research_intel_feed_ts", 0),
        "frame_focus_ts": st.get("frame_focus_ts", 0),
        "frame_focus_idx": st.get("frame_focus_idx", -1),
        "push_unpushed": push_unpushed_state,
        "flap_events": flap_events,
        "flap_slack_ts": flap_slack_ts,
        "alert_fingerprint_slack_ts": alert_fingerprint_slack_ts,
        "alert_recovery_active": alert_recovery_active,
        "alert_recovery_slack_ts": alert_recovery_slack_ts,
        "maintenance_active_ts": now() if maintenance_active else st.get("maintenance_active_ts", 0),
        "maintenance_detail": maintenance_detail if maintenance_active else st.get("maintenance_detail", ""),
        "liveness_absent_since": liveness_absent_since,
        "host_seed": host_seed_cache,
    }
    # DEFAULT-OPEN: the dict above is a hand-maintained literal, so any interval-gated
    # actuator that does `st["<name>_ts"] = now()` without also being listed here had its
    # stamp dropped on persist. On reload it read as 0, so the gate
    # `now() - 0 >= interval` was permanently TRUE: the actuator re-ran EVERY tick rather
    # than hourly, and any run slower than its 300s timeout never landed its work. That is
    # how the miss-review obligation PRODUCER stayed dark (0 of 4209 rows carried a derived
    # obligation; CVE-2026-86950 among them). Forward every `_ts` stamp rather than trusting
    # the literal to stay in sync with the actuators that write one.
    for _k, _v in st.items():
        if _k.endswith("_ts") and _k not in _state_out:
            _state_out[_k] = _v
    save_state(_state_out)


# WARN categories only a human/operator can clear; these must NOT block the --strict deploy
# gate (the autonomous loop cannot resolve them, so failing on them deadlocks deploys). Every
# other WARN — doctor WARN lines, coverage-flat, narrow focus, stale method markers, log-size —
# stays deploy-blocking. Matched by stable substrings taken from the WARN-emitting code:
#   * "manual-check handoff backlog" / "pending finding row" — appleworm-mem doctor cmdDoctor (main.go),
#     N pending finding row(s) awaiting human review; the loop cannot clear the queue.
#   * "cannot read/push remote" — classify_push_health(): SSH key / private-repo auth (operator).
#   * "commit(s) unpushed" / "ready to push to GitHub" — classify_push_health():
#     operator must push/relay the commits.
HUMAN_GATED_WARN_SUBSTRINGS = (
    "manual-check handoff backlog",
    "findings Slack handoff backlog",
    "ignored-submission handoff backlog",
    "pending finding row",
    "cannot read/push remote",
    "commit(s) unpushed",
    "ready to push to GitHub",
    "local disabled checkout origin is not GitHub SSH",
    "payout loop open",  # confirmed findings with no Apple verdict — only a human can submit + record; must not block deploys
    "claude-refusal-spike",  # model refusal is probabilistic; handled by an overseer source request, never a deploy blocker
    "payout-loop-open",  # typed self-audit finding for the same condition (check_payout_loop_open); same human gate
    "operator-prune phantom reward rows",  # self-planted loopback reward rows; only an operator can safely prune the live reward ledger
    "memory anomaly watch",  # hot-lead history is a productivity signal; keep visible but do not block strict deploys that drain it
)


def _warn_atoms(warn_line):
    # A single appleworm-mem "doctor WARN:" summary line can bundle several "[WARN] ..." sub-entries
    # joined by "; ". Split them so one human-gated sub-entry cannot mask a machine-actionable one.
    idx = warn_line.find("[WARN]")
    if idx == -1:
        return [warn_line]
    body = warn_line[idx:]
    if re.search(r"\.\.\.\s*\d+\s+more", body):
        # truncated bundle ("; ... N more"): unshown sub-entries may be machine-actionable => block
        return [warn_line]
    return [seg for seg in body.split("[WARN]") if seg.strip()]


def warn_line_is_human_gated(warn_line):
    # True only when EVERY atom in the WARN line is human-gated; a mixed bundle stays blocking.
    atoms = _warn_atoms(warn_line)
    return bool(atoms) and all(
        any(sub in atom for sub in HUMAN_GATED_WARN_SUBSTRINGS) for atom in atoms
    )


def deploy_gate_warn_atom_is_maintenance_restart(atom):
    # The caller has already proved that the live maintenance marker is fresh.
    # Doctor emits each WARN as a separate atom, but only the singleton atom
    # repeats the marker detail; adjacent worker/launchd atoms still describe
    # the same intentional restart window.
    return any(
        sub in atom
        for sub in (
            "live hunter singleton",
            "live overseer singleton",
            "live hunter workers",
            "live overseer workers",
            "launchd hunt job running",
            "launchd overseer job running",
            "launchd self-audit job loaded",
        )
    )


def strict_blocking_lines():
    """Return the exact summary lines that make --strict fail.

    Single source of truth for the strict gate: the predicate below is
    bool(strict_blocking_lines()), so the exit code and the printed
    explanation can never disagree. A --strict run that exits 1 with no
    output is unactionable — the caller cannot tell a real health failure
    from a crashed/absent summary.

    Strict blocks code/infra-health failures, not hunting-productivity alarms
    that are already surfaced to Slack/overseer and often require deploying the
    improvement that produced them. The "HEALTH WARN" head line is
    intentionally not treated as blocking; only per-finding CRIT:/WARN: lines
    decide.
    """
    try:
        text = self_audit_summary_text()
    except Exception as e:
        return ["SUMMARY_UNREADABLE: %s" % e]
    if not text:
        return ["SUMMARY_UNREADABLE: missing JSON summary_text"]
    lines = []
    for line in text.splitlines():
        if line.startswith("CRIT:"):
            rest = line[len("CRIT:"):].strip()
            key = rest.split(None, 1)[0] if rest else ""
            if key in DEPLOY_NONBLOCKING_CRIT_KEYS:
                continue
            lines.append(line)
            continue
        if line.startswith("WARN:") and not warn_line_is_human_gated(line):
            if any(sub in line for sub in DEPLOY_NONBLOCKING_WARN_SUBSTRINGS):
                continue
            lines.append(line)
    return lines


def summary_has_health_issue():
    return bool(strict_blocking_lines())


def run_strict_gate(stream=None):
    """--strict entry point: print every blocking line, then return the exit code.

    Returns 0 when nothing blocks. Callers must not re-derive the verdict; the
    printed lines and the exit code come from the same list.
    """
    if stream is None:
        stream = sys.stderr
    blockers = strict_blocking_lines()
    if not blockers:
        return 0
    print("self_audit strict blockers:", file=stream)
    for line in blockers:
        print(line, file=stream)
    return 1


def lock_skip_exit_code(strict=False, deploy_gate=False):
    if deploy_gate and not summary_blocks_deploy():
        return 0
    if strict or deploy_gate:
        return 75
    return 0


# Hunting-productivity / self-healing signals that must NOT block a CODE deploy. Frame-stale and
# coverage-flat are "question the frame" alarms about hunting yield, not code health — and deploying the
# improved code is often the fix, so gating the deploy on them recreates the very deadlock we removed.
# The feedback-ledger / pairing-debt WARNs are transient loop state that ages out on its own. The
# launchd --strict run still surfaces all of these; only the deploy gate ignores them.
DEPLOY_NONBLOCKING_CRIT_KEYS = ("frame", "coverage", "exploration")
DEPLOY_MAINTENANCE_CRIT_KEYS = ("runner", "overseer", "appleworm-mem")
# Same policy keyed by WARN finding key (the token after "WARN:"), never by detail text.
# escalation-resource-rot is parked-queue state the overseer re-probes per lead; deploying is
# never its fix, so gating on it deadlocked an unrelated code deploy (71fcb2cc, 2026-10-15).
# escalation-capability-stale is the same parked-queue state, just keyed on duration instead
# of a point-in-time snapshot -- same non-fix-by-deploy reasoning applies identically.
# Keyed by the WARN finding key, never by detail prose. apple-cve-miss-review-obligation is
# false-green ROW state: repairing it means resetting rows to in-progress and landing a durable
# ledger edit, not pushing source -- so gating a deploy on it would refuse the very deploy that
# ships the checker which surfaced it (same reasoning as its sibling apple-cve-miss-review,
# exempted below). It stays in --strict, where the overseer routes it.
DEPLOY_NONBLOCKING_WARN_KEYS = (
    "escalation-resource-rot", "escalation-capability-stale", "host-disk-census",
    "apple-cve-miss-review-obligation",
    # Same false-green ROW state as its sibling above: a dark producer means the
    # hourly -fix-miss-review actuator is stalling (timeout/state), not that source
    # is wrong, so deploying must not be gated on it. Stays in --strict.
    "apple-cve-miss-review-producer",
    # Host trails its enrolled macOS seed. Only the operator can clear this by installing
    # the beta on the runtime host (host decides the version -- CLAUDE.md); pushing source
    # cannot fix it, and gating the deploy channel on it would refuse the very code that
    # surfaces it. Stays in --strict so the overseer surfaces the operator action.
    "host-seed",
    # Chain-loop methodology WARNs (2026-12-14): composable_now=0 is grant_rung starvation
    # (the grant-rung backfill actuator fixes it), and wall-audit-effect is orphan wiring. No
    # UNRELATED code deploy can fix either, so they must not deadlock the deploy channel (same
    # reasoning as escalation-resource-rot). They stay red in --strict for the overseer to route.
    "chain-composability", "wall-audit-effect", "chain-health",
)
DEPLOY_NONBLOCKING_WARN_SUBSTRINGS = (
    "coverage cells flat",
    "feedback loop ledger",
    "feedback pairing debt",
    # Watchdog-reconciled (abandoned) hunt cycles: same self-healing category as the two above --
    # it is a rolling-window rate over the feedback ledger that falls on its own once cycles stop
    # dying before they write an observation, and deploying the improved code is often the fix.
    # Stays visible in the launchd --strict run and routes an appleworm-issue repair lead; only the
    # deploy gate ignores it, so a real cycle-loss regression can never deadlock a code deploy.
    "stale-action reconciliation",
    "unpaired action",
    "class-coverage memory-corruption category not hunted",
    "intervene-scope",
    "ignored-submission suspicious rows",
    "crash corpus suspicious signatures",
    "package-hold timeout:",
    "submitted-surface recording:",
    "hunt.log quiet",
)
# Tart VM health is code/QA infrastructure health, not self-healing ledger noise.
DEPLOY_GATE_NONBLOCKING_WARN_SUBSTRINGS = DEPLOY_NONBLOCKING_WARN_SUBSTRINGS + (
    # Parser inventory gaps are hunting coverage work. Keep --strict red so the
    # overseer routes them, but do not deadlock the channel that deploys fixes.
    "spotlight-importer-coverage",
    "quicklook-handler-coverage",
    # Operator ledger hygiene: visible in doctor/self-audit, but not a source
    # health failure and cannot be repaired by blocking the code deploy channel.
    "submitted-surface tokens scoped",
    # Lab inventory cleanup for retained, unregistered guests. Tart VM health
    # still blocks separately when typed SIP bases are absent or unhealthy.
    "Tart inventory reconciliation",
    "Apple CVE miss-review debt unresolved",
    "variant source/materialization lane(s) blocked without",
    "variant demand missing",
)

# Deploy-gate baseline. scripts/deploy-m2.sh copies the self-audit summary to data/self_audit_summary.pre-deploy.json
# before it syncs source and points APPLEWORM_DEPLOY_GATE_BASELINE at the copy. A WARN key already present before the sync
# was not caused by this deploy, and refusing the deploy cannot repair queue/data state; the ever-growing exemption lists
# above kept missing the next state key (escalation-resource-rot 71fcb2cc; variant-stage-blocked + shipping-blockers
# 2026-10-17, which refused a fully verified deploy after a 20 min hunter drain). Keyed off the typed findings[]
# level/key fields. Code-health keys aggregate many independent checks under one key, so a new failure could hide
# behind an old one: they never take the exemption. A missing, unreadable or stale baseline exempts nothing.
DEPLOY_GATE_CODE_HEALTH_WARN_KEYS = (
    "appleworm-mem", "runner", "overseer", "reaper", "resource-guard", "script-exec-bit", "skill-command-contract",
    "doc-links", "hardcoded-submission-paths", "repo-root-vaddr-file-pollution", "codex-child-age",
    "wall-record-completeness",
)
DEPLOY_GATE_BASELINE_MAX_AGE_S = 3 * 3600


def deploy_gate_baseline_warn_keys():
    path = os.environ.get("APPLEWORM_DEPLOY_GATE_BASELINE", "").strip()
    if not path:
        return frozenset()
    if not os.path.isabs(path):
        path = os.path.join(ROOT, path)
    data = read_json_file(path)
    if not isinstance(data, dict):
        return frozenset()
    try:
        updated = float(data.get("updated_unix") or 0)
    except (TypeError, ValueError):
        return frozenset()
    if updated <= 0 or now() - updated > DEPLOY_GATE_BASELINE_MAX_AGE_S:
        return frozenset()
    keys = set()
    for row in data.get("findings") or []:
        if isinstance(row, dict) and str(row.get("level") or "").strip().upper() == "WARN":
            key = str(row.get("key") or "").strip()
            if key and key not in DEPLOY_GATE_CODE_HEALTH_WARN_KEYS:
                keys.add(key)
    return frozenset(keys)


def warn_line_key(line):
    rest = line[len("WARN:"):].strip() if line.startswith("WARN:") else ""
    return rest.split(None, 1)[0] if rest else ""


def deploy_gate_warn_is_nonblocking(line, maintenance_active=False):
    if line.startswith("WARN:"):
        rest = line[len("WARN:"):].strip()
        if rest and rest.split(None, 1)[0] in DEPLOY_NONBLOCKING_WARN_KEYS:
            return True
    if (
        "Tart VM health" in line
        and "failure_subtype=tart-vm" in line
        and (
            "run-slot contention" in line
            or "tart fleet full" in line
            or "number of VMs exceeds the system limit" in line
        )
    ):
        return True
    if (
        "Tart VM health" in line
        and "routed blocker=sipoff-guest-agent-verify-failed" in line
        and "repair SIP-off derivation" in line
        and "Tart Guest Agent" in line
    ):
        return True
    if (
        "Tart VM health" in line
        and "routed blocker=no-host-exact-guest-agent-source" in line
        and "vanilla IPSW-created VMs not headless tart-exec verifiable" in line
    ):
        return True
    if (
        "Tart VM health" in line
        and "routed blocker=host-exact-guest-agent-source-verify-failed" in line
        and "do not retry this source" in line
        and "first-boot IPSW" in line
    ):
        return True
    if (
        "Tart VM health" in line
        and "routed blocker=softwareupdate-host-refresh-failed" in line
        and "Failed to find SFR recovery volume" in line
        and "fallback VM has no SFR recovery volume" in line
    ):
        return True
    if (
        "Tart VM health" in line
        and "verification-target=" in line
        and "host-exact exempt" in line
    ):
        return True
    atoms = _warn_atoms(line)
    if not atoms:
        return False
    dirty_deploy_allowed = os.environ.get("APPLEWORM_DEPLOY_ALLOW_DIRTY") == "1"
    for atom in atoms:
        if any(sub in atom for sub in HUMAN_GATED_WARN_SUBSTRINGS):
            continue
        if any(sub in atom for sub in DEPLOY_GATE_NONBLOCKING_WARN_SUBSTRINGS):
            continue
        if maintenance_active and deploy_gate_warn_atom_is_maintenance_restart(atom):
            continue
        if dirty_deploy_allowed and "runtime source dirty" in atom:
            continue
        return False
    return True


# Typed Tart blocker classes whose remediation is a SOURCE change in this repo
# (first-boot provisioning, guest bootstrap, verify path). Blocking the deploy on
# them deadlocks the only channel that can ship their fix. Keyed off the typed
# `routed blocker=<class>` field written by scripts/tart-base-refresh.sh, not off
# prose in the reason/next_action, so rewording a blocker cannot silently flip the
# deploy gate.
TART_BASE_BUILDER_GAP_BLOCKER_CLASSES = (
    "ipsw-created-guest-agent-verify-failed",
    "sipon-ipsw-packer-verify-failed",
    # External gui-session prerequisite (no console login -> locked user keybag ->
    # VZ HostKey failure). A source deploy cannot fix it and must not be gated on it.
    "sipon-host-keybag-locked",
)


def deploy_gate_crit_is_nonblocking(line, maintenance_active=False):
    # Keep doctor/--strict red, but do not deadlock source deploys on the exact
    # Tart base-builder gap whose fix requires deploying source.
    if "Tart VM health" not in line:
        return False
    return any(
        "routed blocker=" + klass in line
        for klass in TART_BASE_BUILDER_GAP_BLOCKER_CLASSES
    )


def summary_blocks_deploy():
    maintenance_active, _ = maintenance_restart_marker()
    baseline = deploy_gate_baseline_warn_keys()
    # True iff the summary shows a CODE/INFRA-health failure that should abort a deploy: any CRIT whose
    # category is not a productivity alarm, or any WARN that is neither human-gated nor self-healing.
    try:
        text = self_audit_summary_text()
    except Exception:
        return True
    if not text:
        return True
    for line in text.splitlines():
        if line.startswith("CRIT:"):
            rest = line[len("CRIT:"):].strip()
            key = rest.split(None, 1)[0] if rest else ""
            if key in DEPLOY_NONBLOCKING_CRIT_KEYS:
                continue
            if maintenance_active and key in DEPLOY_MAINTENANCE_CRIT_KEYS:
                continue
            if deploy_gate_crit_is_nonblocking(line, maintenance_active=maintenance_active):
                continue
            return True
        if line.startswith("WARN:"):
            if warn_line_is_human_gated(line):
                continue
            if deploy_gate_warn_is_nonblocking(line, maintenance_active=maintenance_active):
                continue
            if warn_line_key(line) in baseline:
                continue
            return True
    return False


def summary_blocking_lines():
    maintenance_active, _ = maintenance_restart_marker()
    baseline = deploy_gate_baseline_warn_keys()
    try:
        text = self_audit_summary_text()
    except Exception as e:
        return ["SUMMARY_UNREADABLE: %s" % e]
    if not text:
        return ["SUMMARY_UNREADABLE: missing JSON summary_text"]
    lines = []
    for line in text.splitlines():
        if line.startswith("HEALTH"):
            lines.append(line)
            continue
        if line.startswith("CRIT:"):
            rest = line[len("CRIT:"):].strip()
            key = rest.split(None, 1)[0] if rest else ""
            if key not in DEPLOY_NONBLOCKING_CRIT_KEYS:
                if maintenance_active and key in DEPLOY_MAINTENANCE_CRIT_KEYS:
                    continue
                if deploy_gate_crit_is_nonblocking(line, maintenance_active=maintenance_active):
                    continue
                lines.append(line)
            continue
        if line.startswith("WARN:"):
            if warn_line_is_human_gated(line):
                continue
            if deploy_gate_warn_is_nonblocking(line, maintenance_active=maintenance_active):
                continue
            if warn_line_key(line) in baseline:
                continue
            lines.append(line)
    return lines


def ingest_feedback_logs():
    """Auto-close the feedback loop: turn recurring loop-log blockers into typed
    feedback pairs (deduped per signature by appleworm-mem, so it is idempotent across
    cycles). Best-effort — never abort the self-audit if the binary or logs are
    missing, and skip the disabled local checkout (no live loop there)."""
    if local_appleworm_disabled():
        return
    try:
        sh("cd %s && ./bin/appleworm-mem feedback ingest-logs 2>&1" % ROOT, timeout=60)
    except Exception:
        pass


# Markdown link targets we intentionally do not enforce (external URLs,
# generated anchors, well-known external references).
_MD_LINK_EXCLUDE_PREFIXES = ("http://", "https://", "mailto:", "#")


def shell_script_exec_bit_findings(root=None):
    """Every TRACKED shell script that declares a `#!` shebang must be mode 100755.

    A shebang is the file's own statement that it is meant to be RUN as a program. When the git
    index carries 100644 for such a file, any actor that invokes it by path gets `exit 126:
    permission denied` and the work behind it is simply lost. That is not hypothetical: the live
    feedback ledger holds `zsh exit 126: scripts/variant-stage.sh is not executable; target not
    reached` against lead `yield:apple-cve-cve-2026-20607-macos-26-4-libxpc`, and the same 100644
    mode sat on the two other named variant/Tart producers at the time.

    The rule is DERIVED per file from `git ls-files -s` plus the file's own first line — there is no
    script allowlist to maintain, so a newly added producer is covered the moment it is tracked. A
    file with no shebang (a data file, a sourced fragment that declares no interpreter) is not
    claimed to be executable and is deliberately not flagged.
    """
    root = root or ROOT
    try:
        out = subprocess.run(
            ["git", "ls-files", "-s", "--", "*.sh", "*.zsh", "*.bash"],
            cwd=root, capture_output=True, text=True, timeout=30,
        )
    except Exception as exc:
        return ["git ls-files unavailable: %s" % str(exc)[:120]]
    if out.returncode != 0:
        return ["git ls-files failed rc=%d" % out.returncode]
    bad = []
    for line in out.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        meta = parts[0].split()
        if not meta:
            continue
        mode, rel = meta[0], parts[1].strip()
        if mode == "100755":
            continue
        full = os.path.join(root, rel)
        try:
            with open(full, "rb") as fh:
                head = fh.readline(256)
        except Exception:
            continue
        if not head.startswith(b"#!"):
            continue
        bad.append("%s mode=%s (declares %s but is not executable)" % (
            rel, mode, head.strip().decode("utf-8", "replace")[:40]))
    return sorted(bad)


def check_markdown_links():
    """Verify relative Markdown links in AGENTS.md and CLAUDE.md point at
    existing files. Broken internal links rot the documentation tier."""
    broken = []
    link_re = re.compile(r"\[([^\]]+)\]\(([^)]+)\)")
    for base in ("AGENTS.md", "CLAUDE.md"):
        path = os.path.join(ROOT, base)
        try:
            with open(path, "r", encoding="utf-8") as f:
                text = f.read()
        except Exception:
            continue
        for m in link_re.finditer(text):
            target = m.group(2).split("#", 1)[0]
            if not target or target.startswith(_MD_LINK_EXCLUDE_PREFIXES):
                continue
            resolved = os.path.normpath(os.path.join(ROOT, target))
            if not os.path.exists(resolved):
                broken.append("%s -> %s" % (base, target))
    return broken


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Run the APPLEWORM self-audit health monitor")
    ap.add_argument("--strict", action="store_true", help="exit non-zero when the latest summary has WARN/CRIT findings")
    ap.add_argument("--deploy-gate", action="store_true", help="exit non-zero only on CODE/INFRA-health failures (ignores hunting-productivity + self-healing signals) — used by deploy-m2.sh")
    ap.add_argument("--slack", action="store_true", help="allow Slack posting for this invocation even with --strict/--deploy-gate")
    ap.add_argument("--no-slack", action="store_true", help="disable Slack posting for this invocation")
    ap.add_argument("--host-seed-offer-label", action="store_true", help="print the full softwareupdate label of the newest macOS build the enrolled seed offers (empty if the host is current), then exit; the single source scripts/host-seed-autoupdate.sh consumes so the actuator never re-implements the catalog parse")
    args = ap.parse_args()
    if args.host_seed_offer_label:
        _scan = softwareupdate_list_raw()
        if _scan is None:
            print("softwareupdate --list scan failed; host seed status is unknown", file=sys.stderr)
            sys.exit(2)
        _label, _build = parse_softwareupdate_macos_offer(_scan)
        if _label:
            print(("%s-%s" % (_label, _build)) if _build else _label)
        sys.exit(0)
    if args.slack and not args.no_slack:
        SLACK_ENABLED = True
    if args.no_slack or ((args.strict or args.deploy_gate) and not args.slack):
        SLACK_ENABLED = False
    if not audit_locked(ingest_logs=not args.deploy_gate):
        print(
            "[SKIP] self-audit lock held by another run for %.1fs; no overlapping audit executed"
            % SELF_AUDIT_LOCK_TIMEOUT_SEC,
            file=sys.stderr,
        )
        sys.exit(lock_skip_exit_code(strict=args.strict, deploy_gate=args.deploy_gate))
    if args.deploy_gate and summary_blocks_deploy():
        print("self_audit deploy gate blockers:", file=sys.stderr)
        for line in summary_blocking_lines():
            print(line, file=sys.stderr)
        sys.exit(1)
    if args.strict:
        strict_rc = run_strict_gate()
        if strict_rc:
            sys.exit(strict_rc)

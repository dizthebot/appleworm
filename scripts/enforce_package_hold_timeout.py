#!/usr/bin/env python3
"""
Structural timeout enforcer for finished packages parked in a non-terminal hold.

AGENTS.md rule (Deferred concrete primitives rot / GATE 0c): a concrete primitive that is
pushed to "deferred" without a scheduled re-queue or operator escalation has a high
probability of being lost. The same rot applies one stage later, to PACKAGES: a package
that is already evidence-complete can sit in PACKAGE_STATUS.status="hold" indefinitely
because no timeout exists on the hold itself.

Observed 2026-09-17: a submitted-surface package sat at status="hold"
reason="impact-conversion-reopened" for 8 days while ~90 VM runs re-proved the hard wall
its own evidence/target-flag-hard-wall.txt already documented in full. The package was
uid-501 -> kernel, SIP-on, Gate-0 satisfied, and appeared in NO ledger.

This mirrors scripts/enforce_needs_diff_timeout.py, which already enforces the same
"deferred action item, not a wall" rule one stage earlier on research-intel cues.

Per AGENTS.md "Structured signals, not substring matching (HARD RULE)" this enforcer keys
ONLY off typed fields: PACKAGE_STATUS.json {status, reason, updated_unix/updated_at} and
QA_STATUS.json {sip_mode, claims{}}. It never greps report prose.

It does not auto-ship and it does not auto-close: shipping is an operator decision. It
surfaces an explicit ship-or-close item so the hold cannot rot silently.
"""
import json
import os
import re
import sys
import time

ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HOLD_TIMEOUT_DAYS = int(os.environ.get("APPLEWORM_PACKAGE_HOLD_TIMEOUT_DAYS", "7"))
SCAN_DIRS = [d.strip() for d in os.environ.get("APPLEWORM_PACKAGE_SCAN_DIRS", "submissions,work").split(",") if d.strip()]

# Typed non-terminal statuses this rule covers. Terminal states (sent, suppressed) are excluded.
HOLD_STATUSES = {"hold", "not-ready", "addendum-ready", "follow-up-evidence"}
SUBMITTED_LEDGER = os.environ.get("APPLEWORM_SUBMITTED_LEDGER", "data/submitted_surfaces.json")
PIPELINE_SNAPSHOT = os.environ.get("APPLEWORM_PIPELINE_SNAPSHOT", "data/learning/pipeline_latest.json")
TERMINAL_STATUSES = {"sent", "suppressed", "submitted", "rejected"}
CONVERSION_REOPENED_REASONS = {"impact-conversion-reopened"}
OPERATOR_OWNER_VALUES = {"operator", "human", "manual", "external"}
# Typed blocker classes that name work APPLEWORM performs itself. Missing owner with
# one of these classes is treated as autonomous, but an explicit operator/external
# owner is authoritative. Mirrors packageStatusAutonomousWorkBlockerClass in
# cmd/appleworm-mem/package_status.go; keep the two in sync.
AUTONOMOUS_WORK_BLOCKER_CLASSES = {
    "repackage-needed", "poc-missing", "oracle-validity",
    "impact-conversion", "insufficient-impact", "sip-on-proof",
}

# Blocker classes whose resolution includes an autonomous static step (a current-build
# leaf diff / reach check) that needs no human GUI or SIP-on seat. Orthogonal to owner:
# even an operator-owned hold can have its "patched vs still-reachable" question answered
# by the loop itself, which either closes the hold or justifies the seat-gated capture.
# This does NOT change owner-based package-mutation routing; it only exposes that an
# autonomous analysis step exists and is currently unscheduled. sip-on-proof is excluded
# on purpose: it is purely seat-gated and has no autonomous step.
AUTONOMOUS_ANALYSIS_BLOCKER_CLASSES = {"current-build-proof", "needs-diff", "needs-reach"}


GENERIC_SUBMISSION_MATCH_WORDS = {
    "apple",
    "audit",
    "boundary",
    "cve",
    "diff",
    "firmware",
    "gap",
    "hot",
    "lead",
    "parser",
    "privileged",
    "reachable",
    "sibling",
    "sibli",
    "sideeffect",
    "sink",
    "static",
    "target",
    "tcc",
    "trust",
    "variant",
}



def load_submitted_tokens():
    """Tokens from the submitted-surfaces ledger, lowercased.

    On 2026-09-17 three findings surfaced as "open" that the operator had already
    submitted (AppleRAID volumeCount, smbfs NextEntryOffset, NFS CB_SEQUENCE
    OE9000000000074). The NFS token was even present in this ledger -- nothing
    consulted it when a package was surfaced, so this enforcer itself advertised an
    already-submitted package as ship-or-close. Cross-checking here stops that.
    """
    path = os.path.join(ROOT, SUBMITTED_LEDGER)
    data = load_json(path)
    if not isinstance(data, dict):
        return []
    out = []
    for row in data.get("entries") or []:
        tok = (row.get("token") or "").strip().lower()
        if tok:
            out.append(tok)
    return out


# Typed queue kinds that admit an exact package to autonomous lifecycle work
# (runner/queue-kinds.mjs). 2026-10-08: only "package-upgrade" was accepted, so
# holds already queued as package-repair / package-quarantine were reported as
# "lack an active package-upgrade route" -- a false limbo signal that pointed the
# overseer at routing work that already existed. package-blocker (parked typed
# blocker) and package-ready (operator ship decision) are NOT autonomous routes.
PACKAGE_ROUTE_KINDS = frozenset((
    "package-upgrade",
    "package-repair",
    "package-quarantine",
    "package-feedback-retackle",
))


def active_package_upgrade_targets():
    """Map exact package paths admitted to the current typed work queue -> queue kind."""
    snapshot = load_json(os.path.join(ROOT, PIPELINE_SNAPSHOT)) or {}
    queue = ((snapshot.get("metrics") or {}).get("yield_queue") or [])
    targets = {}
    for row in queue:
        if not isinstance(row, dict) or row.get("kind") not in PACKAGE_ROUTE_KINDS:
            continue
        target = row.get("target")
        if not isinstance(target, str) or not target.strip():
            continue
        if not os.path.isabs(target):
            target = os.path.join(ROOT, target)
        targets.setdefault(os.path.normpath(os.path.abspath(target)), row.get("kind"))
    return targets


def submitted_match(package_name, tokens):
    """Conservative overlap test between a package directory name and ledger tokens.

    Deliberately requires ALL significant words of a token to appear in the package
    name, so a token like "nfs" alone cannot shadow every nfs package. This is a
    REVIEW hint, never an automatic suppression -- a false match must not hide a
    genuine finding.
    """
    words = set(distinctive_submission_words(package_name))
    best = None
    for tok in tokens:
        parts = distinctive_submission_words(tok)
        if len(parts) < 2:
            # A single component token ("nfs", "coresymbolication") must never
            # shadow a whole family. Package hold duplicate checks need root-cause
            # identity, not broad standing-protection surface names.
            continue
        overlap = sum(1 for w in parts if w in words)
        if overlap < 2 or overlap * 2 < len(parts):
            # Require at least two distinctive terms and half the token, so a ticket
            # titled "...volume count" still flags a package named "...volume-array"
            # without matching unrelated packages that merely share strategy suffixes.
            continue
        if best is None or overlap > best[1]:
            best = (tok, overlap)
    return best[0] if best else None


def distinctive_submission_words(text):
    words = []
    for word in re.findall(r"[a-z]+|[0-9]+", text.lower()):
        if word.isdigit() or len(word) <= 1:
            continue
        if word in GENERIC_SUBMISSION_MATCH_WORDS:
            continue
        words.append(word)
    return words


def find_status_files():
    out = []
    for rel in SCAN_DIRS:
        base = os.path.join(ROOT, rel)
        if not os.path.isdir(base):
            continue
        try:
            children = os.scandir(base)
        except OSError:
            continue
        with children:
            for child in children:
                if not child.is_dir(follow_symlinks=False):
                    continue
                status = os.path.join(child.path, "PACKAGE_STATUS.json")
                if os.path.isfile(status):
                    out.append(status)
    return sorted(out)


def load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return None


def row_age_days(row, now):
    ts = row.get("updated_unix")
    if isinstance(ts, (int, float)) and ts > 0:
        return (now - float(ts)) / 86400.0
    at = row.get("updated_at") or ""
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            return (now - time.mktime(time.strptime(at[:len(time.strftime(fmt))], fmt))) / 86400.0
        except Exception:
            continue
    return None


def package_owner_class(owner, blocker_class=""):
    value = (owner or "").strip().lower()
    if value in OPERATOR_OWNER_VALUES:
        return "operator"
    if value in ("autonomous", "appleworm", "hunter", "overseer"):
        return "autonomous"
    if not value:
        if (blocker_class or "").strip().lower() in AUTONOMOUS_WORK_BLOCKER_CLASSES:
            return "autonomous"
        return "unowned"
    return "other"


def package_has_typed_blocker(entry):
    return bool((entry.get("blocker_class") or "").strip() and (entry.get("next_action") or "").strip())


def stale_hold_actionability(entry):
    if entry.get("decision_required") == "verify-already-submitted":
        return "verify-already-submitted"
    if entry.get("owner_class") == "operator":
        if entry.get("typed_blocker"):
            return "operator-expired-typed"
        return "operator-expired-untyped"
    if entry.get("routed"):
        return "autonomous-expired-routed"
    return "autonomous-expired-unrouted"


def count_expired_by(expired, field):
    counts = {}
    for entry in expired:
        key = entry.get(field) or "unknown"
        counts[key] = counts.get(key, 0) + 1
    return counts


def evidence_profile(pkg_dir):
    """Typed completeness signals -- file presence and QA_STATUS fields only, never prose."""
    apple_dir = os.path.join(pkg_dir, "apple")
    qa = load_json(os.path.join(pkg_dir, "QA_STATUS.json")) or {}
    claims = qa.get("claims") or {}
    prof = {
        "has_report": os.path.exists(os.path.join(apple_dir, "REPORT.md")),
        "has_zip": any(f.endswith("_submission.zip") for f in os.listdir(pkg_dir)) if os.path.isdir(pkg_dir) else False,
        "has_completeness": os.path.exists(os.path.join(pkg_dir, "COMPLETENESS.txt")),
        "has_redteam": os.path.exists(os.path.join(pkg_dir, "REDTEAM_CHECKLIST.txt")),
        "has_hard_wall": os.path.exists(os.path.join(apple_dir, "evidence", "target-flag-hard-wall.txt")),
        "sip_mode": qa.get("sip_mode", ""),
        "target_flag": claims.get("target_flag", ""),
        "victim_proc": claims.get("victim_proc", ""),
    }
    # "shippable" = the operator-facing artifacts exist AND the Target Flag question is
    # settled per GATE 0b: captured, explicitly not_applicable (logic bugs -- never
    # fabricate a flag), or backed by a hard-wall record when not captured.
    flag_settled = prof["target_flag"] in ("captured", "not_applicable") or prof["has_hard_wall"]
    prof["shippable"] = bool(prof["has_report"] and prof["has_zip"] and flag_settled)
    return prof


def enforce(now=None):
    now = now if now is not None else time.time()
    report = {
        "timeout_days": HOLD_TIMEOUT_DAYS,
        "scanned": 0,
        "expired": [],
        "within_window": [],
        "terminal": [],
        "errors": [],
    }
    submitted_tokens = load_submitted_tokens()
    routed_targets = active_package_upgrade_targets()
    for path in find_status_files():
        row = load_json(path)
        if row is None:
            report["errors"].append({"path": os.path.relpath(path, ROOT), "error": "unreadable or invalid JSON"})
            continue
        report["scanned"] += 1
        status = (row.get("status") or "").strip()
        pkg_dir = os.path.dirname(path)
        name = os.path.basename(pkg_dir)
        if status in TERMINAL_STATUSES:
            report["terminal"].append({"package": name, "status": status})
            continue
        if status not in HOLD_STATUSES:
            continue
        age = row_age_days(row, now)
        entry = {
            "package": name,
            "path": os.path.relpath(path, ROOT),
            "status": status,
            "reason": row.get("reason") or "",
            "owner": row.get("owner") or "",
            "blocker_class": row.get("blocker_class") or "",
            "next_action": row.get("next_action") or "",
            "age_days": round(age, 1) if age is not None else None,
        }
        if age is None:
            entry["error"] = "no parsable updated_unix/updated_at"
            report["errors"].append(entry)
            continue
        if age < HOLD_TIMEOUT_DAYS:
            report["within_window"].append(entry)
            continue
        entry.update(evidence_profile(pkg_dir))
        pkg_key = os.path.normpath(os.path.abspath(pkg_dir))
        entry["routed"] = pkg_key in routed_targets
        entry["route_kind"] = routed_targets.get(pkg_key)
        # Package files can predate a later typed proof blocker. Their presence
        # cannot clear that blocker or make the held package ready to ship.
        if entry["reason"] in CONVERSION_REOPENED_REASONS or package_has_typed_blocker(entry):
            entry["shippable"] = False
        entry["owner_class"] = package_owner_class(entry.get("owner"), entry.get("blocker_class"))
        entry["typed_blocker"] = package_has_typed_blocker(entry)
        hit = submitted_match(name, submitted_tokens)
        entry["possibly_submitted"] = hit or ""
        if hit:
            # Never advertise shipping something the ledger says already went out.
            entry["decision_required"] = "verify-already-submitted"
        else:
            entry["decision_required"] = "ship-or-close" if entry.get("shippable") else "complete-or-close"
        entry["actionability"] = stale_hold_actionability(entry)
        entry["autonomous_analysis_feasible"] = (
            entry.get("blocker_class") in AUTONOMOUS_ANALYSIS_BLOCKER_CLASSES
            and not entry.get("routed")
            and entry.get("decision_required") != "verify-already-submitted"
        )
        report["expired"].append(entry)
    report["expired"].sort(key=lambda e: e.get("age_days") or 0, reverse=True)
    report["routed_expired"] = sum(1 for e in report["expired"] if e.get("routed"))
    report["unrouted_expired"] = len(report["expired"]) - report["routed_expired"]
    report["expired_by_owner_class"] = count_expired_by(report["expired"], "owner_class")
    report["expired_by_actionability"] = count_expired_by(report["expired"], "actionability")
    report["autonomous_analysis_feasible"] = [e["package"] for e in report["expired"] if e.get("autonomous_analysis_feasible")]
    return report


def summarize(report):
    exp = report["expired"]
    if not exp:
        # An unreadable/undated PACKAGE_STATUS must never summarize as "no action" --
        # that is the same silent rot this enforcer exists to prevent.
        if report["errors"]:
            return "package-hold timeout: no expired holds, but errors on %d row(s) (top=%s)" % (
                len(report["errors"]), report["errors"][0].get("package") or report["errors"][0].get("path", "?"))
        return "package-hold timeout: %d hold(s) within %d-day window, no action" % (
            len(report["within_window"]), report["timeout_days"])
    shippable = [e for e in exp if not e.get("routed") and e.get("shippable") and not e.get("possibly_submitted")]
    parts = ["%d package hold(s) stale past %dd" % (len(exp), report["timeout_days"])]
    routed = report.get("routed_expired", 0)
    if routed:
        parts.append("%d already routed to typed package-upgrade work" % routed)
    if shippable:
        parts.append("%d evidence-complete and awaiting a ship-or-close decision (top=%s, %sd)" % (
            len(shippable), shippable[0]["package"], shippable[0]["age_days"]))
    dupes = [e for e in exp if not e.get("routed") and e.get("possibly_submitted")]
    if dupes:
        parts.append("%d match the submitted-surfaces ledger and need a duplicate check first (top=%s)" % (
            len(dupes), dupes[0]["package"]))
    by_action = report.get("expired_by_actionability") or {}
    if by_action.get("autonomous-expired-unrouted"):
        parts.append("%d autonomous stale hold(s) lack an active package-upgrade route" % by_action["autonomous-expired-unrouted"])
    if by_action.get("autonomous-expired-routed"):
        parts.append("%d autonomous stale hold(s) already routed but unresolved" % by_action["autonomous-expired-routed"])
    analysis = [e for e in exp if e.get("autonomous_analysis_feasible")]
    if analysis:
        parts.append("%d hold(s) have an unscheduled autonomous current-build diff (top=%s)" % (
            len(analysis), analysis[0]["package"]))
    if by_action.get("operator-expired-untyped"):
        parts.append("%d operator-owned stale hold(s) missing blocker_class/next_action" % by_action["operator-expired-untyped"])
    if by_action.get("operator-expired-typed"):
        parts.append("%d operator-owned stale hold(s) have typed manual blockers" % by_action["operator-expired-typed"])
    if report["errors"]:
        parts.append("errors on %d row(s)" % len(report["errors"]))
    return "package-hold timeout: " + "; ".join(parts)


def main():
    try:
        report = enforce()
    except Exception as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        sys.exit(1)
    print(json.dumps(report, indent=2))
    print(summarize(report), file=sys.stderr)


if __name__ == "__main__":
    main()

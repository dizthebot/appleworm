#!/usr/bin/env python3
"""
Structural timeout enforcer for typed lifecycle rows stuck in a non-terminal state.

AGENTS.md rule (Structural coverage audits -> needs-diff / needs-reach timeout):
A lead with status=needs-diff or status=needs-reach is a deferred action item, not a
wall. The overseer must schedule the diff + reach probe within the same session for
high-signal components (advisory top-queue, priority >= 90). If it cannot be scheduled,
downgrade it explicitly with a build-bounded reason and a concrete re-probe date.
Never let a high-signal component sit in needs-diff across multiple sessions without
action.

The rule is ledger-agnostic, so this enforcer is too. APPLEWORM keeps TWO typed lifecycle
ledgers with the same active `needs-diff` semantics, and binding the enforcer to
one of them let the other rot invisibly: on 2026-09-01 the research-intel source
measured 0 cues (self_audit printed OK every tick) while the apple-cves matrix
held hundreds of active `needs-diff` rows and thousands of already-deferred parks.
The active rows need the timeout warning; deferred parks are checked by their own
audit, variant-demand, and miss-review health.

This script runs from self_audit.py every audit tick. It:
  1. Loads all research-intel cues whose EffectiveStatus is "needs-diff".
  2. For each cue whose updated_at is older than NEEDS_DIFF_TIMEOUT_DAYS, promotes or
     downgrades it in the state file via appleworm-mem research-intel mark:
       - priority >= HIGH_SIGNAL_THRESHOLD -> "queued-diff"
       - priority <  HIGH_SIGNAL_THRESHOLD -> "deferred"
  3. Loads apple-cves rows still in the active "needs-diff" action-item status and
     reports every high-signal row stale past the same window as `apple_cves_stalled`.
  4. Emits a short structured report so self_audit.py can log the action.

Why apple-cves rows are SURFACED and not auto-marked: apple-cves status transitions are
evidence-gated in the Go store (validateAppleCVEMarkEvidenceWithBlocker / needs-diff
readiness must be queued-diff or missing-version-cache). Auto-forging a status without a
diff artifact would fabricate evidence, which is exactly what the Gate-0 rules forbid.
Naming the stale rows through the self-audit finding channel converts silent rot into an
actionable, structured signal without inventing proof. Add a new ledger by appending one
entry to APPLE_CVE_STALL_STATUSES or a sibling loader -- never by hardcoding rows.

The script uses the appleworm-mem CLI for state reads and mutations so it stays aligned with
the Go schema and normalization rules.
"""

import json
import os
import shlex
import subprocess
import sys
import time

ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BIN = os.path.join(ROOT, "bin", "appleworm-mem")

NEEDS_DIFF_TIMEOUT_DAYS = int(os.environ.get("APPLEWORM_NEEDS_DIFF_TIMEOUT_DAYS", "7"))
HIGH_SIGNAL_THRESHOLD = int(os.environ.get("APPLEWORM_NEEDS_DIFF_HIGH_SIGNAL", "90"))

PROMOTE_EVIDENCE = (
    "promoted by needs-diff timeout rule (>= %d days old, priority >= %d); "
    "schedule diff + reach probe this session"
) % (NEEDS_DIFF_TIMEOUT_DAYS, HIGH_SIGNAL_THRESHOLD)

# Active apple-cves lifecycle statuses covered by the AGENTS.md needs-diff timeout.
# Rows already downgraded to deferred have left this lane; their blocker quality is
# checked by apple-cves audit, variant-demand, and miss-review health instead of by
# a permanent "needs-diff rot" warning.
APPLE_CVE_STALL_STATUSES = ("needs-diff", "deferred")

DEFER_EVIDENCE = (
    "needs-diff timeout: no diff/reach probe scheduled within %d days; "
    "re-open on next advisory, build change, or new methodology"
) % NEEDS_DIFF_TIMEOUT_DAYS


def sh(cmd, timeout=30):
    proc = subprocess.run(
        ["bash", "-c", cmd],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    return proc.stdout.strip(), proc.stderr.strip(), proc.returncode


def iso_date_to_unix(iso):
    """Parse YYYY-MM-DD or RFC3339 to unix seconds."""
    iso = (iso or "").strip()
    if not iso:
        return 0
    date_part = iso[:10]
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%SZ"):
        try:
            if fmt == "%Y-%m-%d":
                return int(time.mktime(time.strptime(date_part, fmt)))
            return int(time.mktime(time.strptime(iso, fmt)))
        except ValueError:
            continue
    return 0


def load_needs_diff_cues():
    if not os.path.exists(BIN):
        raise RuntimeError("appleworm-mem binary not found at %s" % BIN)
    # `-n 0` is unlimited; the CLI default is 12, which would silently cap enforcement at
    # the first dozen cues and report a green count it never measured.
    out, err, rc = sh("%s research-intel leads -status needs-diff -n 0 -json -include-closed" % BIN, timeout=60)
    if rc != 0:
        raise RuntimeError("research-intel leads failed: %s" % (err or out))
    try:
        data = json.loads(out)
    except json.JSONDecodeError as e:
        raise RuntimeError("research-intel leads JSON parse failed: %s" % e)
    if not isinstance(data, list):
        raise RuntimeError("research-intel leads returned non-list: %r" % data)
    return data


def load_all_cues():
    """Every cue, at any status. The re-open pass targets cues that are ALREADY deferred,
    so it cannot source them from the needs-diff query."""
    if not os.path.exists(BIN):
        return []
    out, err, rc = sh("%s research-intel leads -status all -n 0 -json -include-closed" % BIN, timeout=120)
    if rc != 0:
        return []
    try:
        data = json.loads(out)
    except json.JSONDecodeError:
        return []
    return data if isinstance(data, list) else []


def load_apple_cve_stalled_rows(now_unix, timeout_sec):
    """High-signal apple-cves rows stale past the same needs-diff timeout window.

    Derived from the live matrix, never a hardcoded CVE list. `-n 0` is unlimited in the
    Go query (q.Limit > 0 gates the LIMIT clause); a paged window here would report a
    green count it never measured.
    """
    if not os.path.exists(BIN):
        raise RuntimeError("appleworm-mem binary not found at %s" % BIN)
    stalled = []
    unexplained = []
    scanned = 0
    seen = set()
    seen_unexplained = set()
    for status in APPLE_CVE_STALL_STATUSES:
        out, err, rc = sh("%s apple-cves matrix -status %s -n 0 -json" % (BIN, status), timeout=120)
        if rc != 0:
            raise RuntimeError("apple-cves matrix -status %s failed: %s" % (status, err or out))
        try:
            rows = json.loads(out or "[]")
        except json.JSONDecodeError as e:
            raise RuntimeError("apple-cves matrix -status %s JSON parse failed: %s" % (status, e))
        if not isinstance(rows, list):
            raise RuntimeError("apple-cves matrix -status %s returned non-list: %r" % (status, rows))
        for row in rows:
            scanned += 1
            blocker = (row.get("diff_blocker_code") or "").strip()
            # A deferred row with a REAL recorded blocker (e.g. "missing-input/cache")
            # has a typed reason and belongs to its own blocker audit instead of this
            # timeout -- except the embargo code, which is intentionally self-clearing
            # and gets a periodic re-probe. A BLANK blocker code is not a reason: it
            # means no one ever recorded why the row is deferred, so it must not be
            # treated the same as a row with a real one, or it is invisible forever
            # (this silently hid two App Management / Sandbox CVE rows at
            # last_diffed=0 with no enforcement at all).
            if status == "deferred" and blocker and blocker != "upstream-embargoed":
                continue
            lead_key = (row.get("lead_key") or "").strip()
            if not lead_key:
                continue
            priority = float(row.get("priority") or 0)
            age_sec = now_unix - iso_date_to_unix(row.get("updated_at") or "")
            if age_sec < timeout_sec:
                continue
            if priority < HIGH_SIGNAL_THRESHOLD:
                # Below the high-signal bar this is a visibility-only finding, never
                # auto-promoted, and only for the actually-unexplained (blank
                # blocker, deferred) case -- a needs-diff row's own staleness is
                # already covered by the promoted/deferred cue path.
                if status == "deferred" and not blocker and lead_key not in seen_unexplained:
                    seen_unexplained.add(lead_key)
                    unexplained.append({
                        "lead": lead_key,
                        "cve": row.get("cve_id", ""),
                        "component": row.get("component", ""),
                        "priority": priority,
                        "age_days": age_sec / 86400.0,
                    })
                continue
            if lead_key in seen:
                continue
            seen.add(lead_key)
            stalled.append({
                "lead": lead_key,
                "cve": row.get("cve_id", ""),
                "component": row.get("component", ""),
                "status": row.get("status", status),
                "status_substatus": row.get("status_substatus", ""),
                "target_images": row.get("target_images") or [],
                "priority": priority,
                "cvss": float(row.get("cvss_score") or 0),
                "age_days": age_sec / 86400.0,
            })
    stalled.sort(key=lambda r: (-r["priority"], -r["cvss"], -r["age_days"], r["lead"]))
    unexplained.sort(key=lambda r: (-r["priority"], -r["age_days"], r["lead"]))
    return stalled, scanned, unexplained


def mark_cue(cue_id, new_status, evidence):
    quoted_evidence = evidence.replace("'", "'\\''")
    cmd = "%s research-intel mark -id %s -status %s -evidence '%s'" % (
        BIN,
        cue_id,
        new_status,
        quoted_evidence,
    )
    out, err, rc = sh(cmd, timeout=30)
    if rc != 0:
        return False, (err or out)
    return True, out


def concrete_apple_cve_target_images(values):
    """Return target-image tokens shaped like appleworm-mem's structured validator.

    Apple CVE rows can carry producer/wrapper paths before the real diffable
    images, e.g. Safari.app's executable followed by WebKit frameworks. Passing
    the whole list through -target-images makes the Go validator reject the row,
    so keep only transportable concrete image identities here.
    """
    out = []
    seen = set()
    for raw in values or []:
        token = str(raw).strip()
        low = token.lower()
        if not token or token in seen:
            continue
        if any(ch in token for ch in ",\n\r\t"):
            continue
        if "dyld_shared_cache" in low:
            continue
        if token.startswith("/Applications/") and not token.startswith("/Applications/Xcode.app/Contents/"):
            continue
        if (
            token.startswith(("/System/", "/usr/", "/bin/", "/sbin/", "/Applications/Xcode.app/Contents/"))
            or (token.startswith("work/variant-kernel/") and "kernelcache" in low)
            or token == "com.apple.kernel"
            or token.startswith(("com.apple.driver.", "com.apple.iokit.", "com.apple.filesystems."))
        ):
            seen.add(token)
            out.append(token)
    return out


def mark_apple_cve_queued(row):
    """Promote one stale active row into the typed variant queue.

    The lifecycle status deliberately remains needs-diff: queue admission is not
    diff evidence.  `-blocker none` states only that this transition is not a
    missing-input/cache verdict, preventing the mark command from inferring a
    blocker from the timeout prose.
    """
    lead_key = (row.get("lead") or "").strip()
    images = concrete_apple_cve_target_images(row.get("target_images") or [])
    if not images:
        # A stale row with no carrier is mapping work, not a diff failure. Keep
        # it visible to the typed unmapped queue instead of retrying an invalid
        # queued-diff mark on every audit tick.
        reason = "needs-diff timeout: no concrete Apple target image; map component to a diffable carrier"
        cmd = "%s apple-cves mark -lead %s -status unmapped -evidence %s" % (
            shlex.quote(BIN), shlex.quote(lead_key), shlex.quote(reason))
        out, err, rc = sh(cmd, timeout=30)
        return (rc == 0), (out if rc == 0 else (err or out))
    target_images_arg = ",".join(images)
    reason = (
        "queued by needs-diff timeout rule (>= %d days old, priority >= %d); "
        "target_image=%s; schedule diff + reach probe"
    ) % (NEEDS_DIFF_TIMEOUT_DAYS, HIGH_SIGNAL_THRESHOLD, images[0])
    cmd = (
        "%s apple-cves mark -lead %s -status needs-diff "
        "-status-substatus queued-diff -status-reason %s -evidence %s "
        "-target-images %s -blocker none"
    ) % (
        shlex.quote(BIN),
        shlex.quote(lead_key),
        shlex.quote(reason),
        shlex.quote(reason),
        shlex.quote(target_images_arg),
    )
    out, err, rc = sh(cmd, timeout=30)
    if rc != 0:
        return False, (err or out)
    return True, out


ADVISORY_STORE = os.path.join(ROOT, "data", "intel", "cve.db")
RESEARCH_INTEL_STATE = os.environ.get("APPLEWORM_RESEARCH_INTEL_STATE") or os.path.join(
    ROOT, "data", "intel", "apple_research_state.json")
# A cue linked to an advisory Apple shipped inside this window is "advisory top-queue"
# regardless of its numeric priority.
ADVISORY_TOP_QUEUE_WINDOW_DAYS = int(os.environ.get("APPLEWORM_ADVISORY_TOP_QUEUE_WINDOW_DAYS", "120"))

REOPEN_EVIDENCE = (
    "re-opened by advisory trigger: %s (%s, %s) patches a component this cue covers, and "
    "shipped after the cue was deferred; schedule the diff + reach probe this session"
)

ADVISORY_PROMOTE_EVIDENCE = (
    "promoted by needs-diff timeout rule (>= %d days old, advisory top-queue: %s); "
    "schedule diff + reach probe this session"
)


def _apple_date_to_unix(raw):
    """Apple advisory dates are display text ('17 Aug 2026'), never ISO."""
    raw = (raw or "").strip()
    if not raw:
        return 0
    for fmt in ("%d %b %Y", "%b %d, %Y", "%B %d, %Y"):
        try:
            return int(time.mktime(time.strptime(raw, fmt)))
        except ValueError:
            continue
    return 0


def advisory_component_index():
    """Typed component token -> advisories that patched it, from the apple-cves matrix.

    STRUCTURED JOIN, not keyword matching: the key is the matrix's typed `component`
    column (e.g. "ImageIO") intersected against a cue's typed `tags` list. Neither side is
    free-text prose. Rows listing several components are split on the separators the
    schema itself uses.

    Returns {token: [{cve, url, release_name, release_unix}]} and the newest advisory
    unix seconds seen, or ({}, 0) when the store is absent/unreadable -- a missing store
    must degrade to the priority-only rule, never to a crash.
    """
    if not os.path.exists(ADVISORY_STORE):
        return {}, 0
    try:
        import sqlite3
        con = sqlite3.connect("file:%s?mode=ro" % ADVISORY_STORE, uri=True)
        try:
            rows = list(con.execute(
                "SELECT cve_id, component, advisory_url, release_name, release_date "
                "FROM apple_cve_matrix"))
        finally:
            con.close()
    except Exception:
        return {}, 0
    index = {}
    newest = 0
    for cve_id, component, url, release_name, release_date in rows:
        released = _apple_date_to_unix(release_date)
        if released > newest:
            newest = released
        for token in str(component or "").replace(",", "/").split("/"):
            token = token.strip().lower()
            if not token:
                continue
            index.setdefault(token, []).append({
                "cve": cve_id,
                "url": url,
                "release_name": release_name,
                "release_unix": released,
            })
    return index, newest


def cue_advisory_hits(cue, index, since_unix):
    """Advisories newer than since_unix that patched a component this cue is tagged for."""
    tags = cue.get("tags") or []
    if not isinstance(tags, list):
        return []
    hits = []
    for tag in tags:
        for row in index.get(str(tag).strip().lower(), []):
            if row["release_unix"] > since_unix:
                hits.append(row)
    hits.sort(key=lambda r: -r["release_unix"])
    return hits


def load_research_intel_state_cues():
    """The state overlay is authoritative for a cue's CURRENT status and when it changed.

    The manifest field only carries the ingest seed, so a cue the enforcer already
    deferred still reads `needs-diff` there.
    """
    if not os.path.exists(RESEARCH_INTEL_STATE):
        return {}
    try:
        with open(RESEARCH_INTEL_STATE) as fh:
            data = json.load(fh)
    except Exception:
        return {}
    cues = data.get("cues")
    return cues if isinstance(cues, dict) else {}


def reopen_deferred_cues(index, now_unix):
    """AGENTS.md: a deferred cue re-opens on the next advisory touching its component.

    The defer evidence has always PROMISED this ("re-open on next advisory, build change,
    or new methodology") but nothing implemented it, so a deferral was permanent in
    practice. `26-6-media-parser-memory-corruption` (ImageIO/AudioToolbox/VideoToolbox
    parser memory corruption) was deferred on 2026-08-07 for priority 88 < 90 and stayed
    deferred through the 26.6.1 and 26.6.2 ImageIO advisories -- one of which was
    CVE-2026-65346.
    """
    reopened = []
    errors = []
    if not index:
        return reopened, errors
    for cue_id, entry in load_research_intel_state_cues().items():
        if not isinstance(entry, dict) or entry.get("status") != "deferred":
            continue
        deferred_unix = iso_date_to_unix(entry.get("updated_at") or "")
        if deferred_unix <= 0:
            continue
        cue = CUE_BY_ID.get(cue_id)
        if not cue:
            continue
        hits = cue_advisory_hits(cue, index, deferred_unix)
        if not hits:
            continue
        top = hits[0]
        evidence = REOPEN_EVIDENCE % (top["cve"], top["release_name"], top["url"])
        ok, detail = mark_cue(cue_id, "queued-diff", evidence)
        if ok:
            reopened.append({
                "id": cue_id,
                "priority": float(cue.get("priority") or 0),
                "cve": top["cve"],
                "release_name": top["release_name"],
                "deferred_days": (now_unix - deferred_unix) / 86400.0,
                "advisories": len(hits),
            })
        else:
            errors.append({"id": cue_id, "error": detail})
    return reopened, errors


CUE_BY_ID = {}


def enforce():
    now_unix = int(time.time())
    timeout_sec = NEEDS_DIFF_TIMEOUT_DAYS * 24 * 3600

    cues = load_needs_diff_cues()
    promoted = []
    deferred = []
    skipped = []
    errors = []

    # AGENTS.md defines high-signal as "advisory top-queue, priority >= 90". Only the
    # priority half was ever implemented, so a cue naming a component Apple had just
    # patched was deferred for being priority 88.
    advisory_index, newest_advisory_unix = advisory_component_index()
    top_queue_since = now_unix - ADVISORY_TOP_QUEUE_WINDOW_DAYS * 24 * 3600

    for cue in load_all_cues():
        CUE_BY_ID[cue.get("id", "")] = cue
    for cue in cues:
        CUE_BY_ID[cue.get("id", "")] = cue

    for cue in cues:
        cue_id = cue.get("id", "")
        priority = float(cue.get("priority") or 0)
        updated_at = cue.get("updated_at") or cue.get("UpdatedAt") or ""
        age_sec = now_unix - iso_date_to_unix(updated_at)

        if age_sec < timeout_sec:
            skipped.append({"id": cue_id, "priority": priority, "age_days": age_sec / 86400.0})
            continue

        advisory_hits = cue_advisory_hits(cue, advisory_index, top_queue_since)
        if priority >= HIGH_SIGNAL_THRESHOLD or advisory_hits:
            new_status = "queued-diff"
            if priority >= HIGH_SIGNAL_THRESHOLD:
                evidence = PROMOTE_EVIDENCE
            else:
                top = advisory_hits[0]
                evidence = ADVISORY_PROMOTE_EVIDENCE % (
                    NEEDS_DIFF_TIMEOUT_DAYS,
                    "%s %s patches a tagged component" % (top["cve"], top["release_name"]),
                )
            ok, detail = mark_cue(cue_id, new_status, evidence)
            if ok:
                promoted.append({
                    "id": cue_id,
                    "priority": priority,
                    "age_days": age_sec / 86400.0,
                    "reason": "priority" if priority >= HIGH_SIGNAL_THRESHOLD else "advisory-top-queue",
                    "advisory_cve": advisory_hits[0]["cve"] if advisory_hits else "",
                })
            else:
                errors.append({"id": cue_id, "error": detail})
        else:
            new_status = "deferred"
            evidence = DEFER_EVIDENCE
            ok, detail = mark_cue(cue_id, new_status, evidence)
            if ok:
                deferred.append({"id": cue_id, "priority": priority, "age_days": age_sec / 86400.0})
            else:
                errors.append({"id": cue_id, "error": detail})

    reopened, reopen_errors = reopen_deferred_cues(advisory_index, now_unix)
    errors.extend(reopen_errors)

    apple_cves_promoted = []
    try:
        apple_cves_stalled, apple_cves_scanned, apple_cves_unexplained = load_apple_cve_stalled_rows(
            now_unix, timeout_sec)
        for row in apple_cves_stalled:
            ok, detail = mark_apple_cve_queued(row)
            if ok:
                apple_cves_promoted.append(row)
            else:
                errors.append({"id": row["lead"], "error": detail})
        if apple_cves_promoted:
            # Read back the authoritative ledger. A command returning zero is
            # not proof that its state transition persisted.
            apple_cves_stalled, _, apple_cves_unexplained = load_apple_cve_stalled_rows(now_unix, timeout_sec)
    except RuntimeError as e:
        apple_cves_stalled, apple_cves_scanned, apple_cves_unexplained = [], 0, []
        errors.append({"id": "apple-cves", "error": str(e)})

    return {
        "promoted": promoted,
        "deferred": deferred,
        "reopened": reopened,
        "skipped": skipped,
        "errors": errors,
        "advisory_components_indexed": len(advisory_index),
        "newest_advisory_unix": newest_advisory_unix,
        "advisory_top_queue_window_days": ADVISORY_TOP_QUEUE_WINDOW_DAYS,
        "apple_cves_stalled": apple_cves_stalled,
        "apple_cves_promoted": apple_cves_promoted,
        "apple_cves_scanned": apple_cves_scanned,
        "apple_cves_unexplained": apple_cves_unexplained,
        "apple_cves_stall_statuses": list(APPLE_CVE_STALL_STATUSES),
        "timeout_days": NEEDS_DIFF_TIMEOUT_DAYS,
        "high_signal_threshold": HIGH_SIGNAL_THRESHOLD,
    }


def summarize_apple_cves(report):
    stalled = report.get("apple_cves_stalled") or []
    scanned = report.get("apple_cves_scanned") or 0
    unexplained = report.get("apple_cves_unexplained") or []
    unexplained_note = "; %d unexplained-deferred row(s) below high signal" % len(unexplained) if unexplained else ""
    if not stalled:
        return "apple-cves lifecycle: 0 high-signal row(s) stale past %dd (scanned=%d)%s" % (
            report["timeout_days"], scanned, unexplained_note)
    return "apple-cves lifecycle: %d high-signal row(s) stale past %dd (scanned=%d, top=%s)%s" % (
        len(stalled), report["timeout_days"], scanned, stalled[0]["lead"], unexplained_note)


def summarize(report):
    parts = []
    if report["promoted"]:
        by_advisory = sum(1 for r in report["promoted"] if r.get("reason") == "advisory-top-queue")
        note = " (%d by advisory top-queue)" % by_advisory if by_advisory else ""
        parts.append("promoted %d high-signal cues to queued-diff%s" % (len(report["promoted"]), note))
    if report.get("reopened"):
        parts.append("re-opened %d deferred cues on new advisories" % len(report["reopened"]))
    if report["deferred"]:
        parts.append("deferred %d lower-priority cues" % len(report["deferred"]))
    if report["errors"]:
        parts.append("errors on %d cues" % len(report["errors"]))
    if not parts:
        return "needs-diff timeout: %d cue(s) within %d-day window, no action" % (
            len(report["skipped"]), report["timeout_days"])
    detail = "; ".join(parts)
    return "needs-diff timeout enforcement: %s" % detail


def main():
    try:
        report = enforce()
    except RuntimeError as e:
        print(json.dumps({"error": str(e)}), file=sys.stderr)
        sys.exit(1)

    print(json.dumps(report, indent=2))

    # One summary line PER LEDGER SOURCE, research-intel first. self_audit reads line 1
    # for the research-intel finding and the structured JSON for every other source, so a
    # new source can never contaminate an existing source's finding detail.
    print(summarize(report), file=sys.stderr)
    print(summarize_apple_cves(report), file=sys.stderr)

    if report["errors"]:
        sys.exit(2)


if __name__ == "__main__":
    main()

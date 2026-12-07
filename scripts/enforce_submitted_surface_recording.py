#!/usr/bin/env python3
"""Structural enforcer: a submitted/sent package MUST appear in the submitted-surfaces ledger.

AGENTS.md rule (Ledger hygiene): "A missing or dirty submitted-surfaces ledger silently
disables the crash/flag gate and packageFinding dedup, causing submitted/dead arms to
re-rank at their frozen mean." data/submitted_surfaces.json is a PROJECTION of
data/hunt_events.jsonl (surface/submitted + verdict/recorded:submitted events, keyed by
token). A surface only counts as submitted if such an event exists.

Observed 2026-09-26 (OE90000000079, PrintUITool print-entitlement App-Sandbox network
escape): the finding was submitted to Apple out-of-band on 2026-09-04. The loop's submit
path never ran, so NO surface/submitted event was emitted, so the surface never entered the
ledger. With no token to suppress, the printuitool arm re-ranked at its frozen mean and the
loop re-packaged the SAME finding on 2026-09-24 under a DRIFTED surface string
(xpc:com.apple.printuitool.agent -> sideeffect:sandbox-network-egress), dodging even the
older hold dir. Two holes: (1) out-of-band submissions emit no event; (2) the suppress token
is the drifting surface string, not the stable Lead identity that findings.go maintains so
"package dedup must survive strategy renames".

This enforcer closes both. For every package whose TYPED PACKAGE_STATUS.status is
submitted/sent, it guarantees a surface/submitted event keyed on EVERY stable identity string
the package advertises -- the Lead (stable lease identity) plus the surface alias -- so a
later strategy rename still dedups. Marking a dir submitted, by loop OR operator hand, becomes
the single source of truth; the event auto-follows.

Per AGENTS.md "Structured signals, not substring matching (HARD RULE)" it keys ONLY off typed
fields: PACKAGE_STATUS.json {status, lead, ticket, reason}, COMPLETENESS.txt structured
key=value lines (Lead:, surface=), and APPLEWORM_PACKAGE.json {surface}. It never greps report
prose; a package that advertises no typed identity is FLAGGED, never guessed.

Cost model: the common path reads only the small projected ledger + the package status files.
The 706MB event log is streamed (line-by-line, memory-light) ONLY when a candidate gap exists,
to confirm the token is really absent (the projection can be stale) before emitting, and to
re-project the ledger so the suppressors see the token immediately.
"""
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCAN_DIRS = [d.strip() for d in os.environ.get("APPLEWORM_PACKAGE_SCAN_DIRS", "submissions,work").split(",") if d.strip()]
SUBMITTED_LEDGER = os.environ.get("APPLEWORM_SUBMITTED_LEDGER", "data/submitted_surfaces.json")
HUNT_LOG = os.environ.get("APPLEWORM_HUNT_LOG", "data/hunt_events.jsonl")
APPLEWORM_MEM = os.environ.get("APPLEWORM_MEM_BIN") or os.path.join(ROOT, "bin", "appleworm-mem")
# Auto-emit the missing event by default (the whole point is to stop relying on a manual step).
# Set APPLEWORM_SUBMITTED_SURFACE_AUTORECORD=0 for report-only / dry-run.
AUTORECORD = os.environ.get("APPLEWORM_SUBMITTED_SURFACE_AUTORECORD", "1").strip() not in ("0", "false", "no", "")

# Terminal statuses that mean the package went to Apple.
SUBMITTED_STATUSES = {"submitted", "sent"}

_LEAD_RE = re.compile(r"(?mi)^\s*Lead:\s*(\S+)\s*$")
# surface= may contain spaces ("Notes / Local Network"); it runs to an optional strategy= on the
# same line. Capturing only the first word turned a trustd finding into a bare "Notes" blanket.
_SURFACE_RE = re.compile(r"(?mi)\bsurface=(.+?)(?:\s+strategy=(\S*))?[ \t]*$")
_TOKEN_RE = re.compile(r"[a-z0-9]+")


def scoped_identity(tok):
    """True when tok tokenizes (same rule as Go tokenizeSurfaceStrategy) into >=2 tokens.

    A single-token needle with no ticket/discriminator is exactly what Go
    UnscopedStandingProtectionTokens flags: it blanket-blocks every finding on the surface.
    The auto-recorder must never mint one.
    """
    return len(_TOKEN_RE.findall((tok or "").lower())) >= 2
_OE_RE = re.compile(r"OE\d{6,}")


def load_json(path):
    try:
        with open(path) as fh:
            return json.load(fh)
    except Exception:
        return None


def projection_header():
    return {
        "_projected_from": HUNT_LOG,
        "_projected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def atomic_write_json(path, doc):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def append_hunt_event_go(log_path, event_type, payload):
    subprocess.run(
        [
            APPLEWORM_MEM,
            "hunt-log",
            "append",
            "--log",
            log_path,
            "--type",
            event_type,
            "--payload",
            json.dumps(payload, separators=(",", ":")),
        ],
        cwd=ROOT,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        timeout=30,
    )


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


def completeness_fields(pkg_dir):
    """Typed key=value identity lines from COMPLETENESS.txt (structured, not prose)."""
    path = os.path.join(pkg_dir, "COMPLETENESS.txt")
    try:
        with open(path) as fh:
            text = fh.read()
    except Exception:
        return {}
    out = {}
    m = _LEAD_RE.search(text)
    if m:
        out["lead"] = m.group(1)
    m = _SURFACE_RE.search(text)
    if m:
        out["surface"] = m.group(1).strip()
        if m.group(2):
            out["strategy"] = m.group(2).strip()
    return out


def resolve_identities(pkg_dir, row):
    """Ordered, de-duplicated list of stable identity tokens this package advertises.

    Preference order (most stable first): PACKAGE_STATUS.lead, COMPLETENESS Lead:, then the
    surface alias. Recording every advertised identity is what neutralises the surface-key
    drift that caused OE90000000079 to re-surface under a renamed strategy.
    """
    fields = completeness_fields(pkg_dir)
    ordered = []
    lead = row.get("lead")
    if isinstance(lead, str) and lead.strip():
        ordered.append(lead.strip())
    if fields.get("lead"):
        ordered.append(fields["lead"])
    if fields.get("surface"):
        if not fields.get("strategy"):
            ordered.append(fields["surface"])
        if fields.get("strategy"):
            # surface+strategy is the precise discriminator for the submitted primitive; it
            # token-sequence-matches the same (surface, strategy) arm and nothing else.
            ordered.append("%s %s" % (fields["surface"], fields["strategy"]))
    package_meta = load_json(os.path.join(pkg_dir, "APPLEWORM_PACKAGE.json"))
    if isinstance(package_meta, dict):
        surface = package_meta.get("surface")
        if isinstance(surface, str) and surface.strip():
            ordered.append(surface.strip())
    seen = set()
    out = []
    for tok in ordered:
        if tok and tok not in seen and scoped_identity(tok):
            seen.add(tok)
            out.append(tok)
    return out


def legacy_blanket_identities(pkg_dir, row):
    """Single-token identities the pre-fix recorder would have minted for this package."""
    fields = completeness_fields(pkg_dir)
    cands = [row.get("lead") if isinstance(row.get("lead"), str) else "", fields.get("lead", "")]
    if fields.get("surface"):
        cands.append(fields["surface"].split()[0])
    return {c.strip() for c in cands if c and c.strip() and not scoped_identity(c)}


def resolve_ticket(row):
    tk = row.get("ticket")
    if isinstance(tk, str) and _OE_RE.search(tk):
        return _OE_RE.search(tk).group(0)
    m = _OE_RE.search(str(row.get("reason") or ""))
    return m.group(0) if m else ""


def load_ledger_tokens():
    """Cheap read of the projected ledger (small file)."""
    data = load_json(os.path.join(ROOT, SUBMITTED_LEDGER))
    if not isinstance(data, dict):
        return set()
    return {(row.get("token") or "").strip() for row in (data.get("entries") or []) if row.get("token")}


class RetractedTokens(set):
    """Tokens whose latest event is surface/protection-retracted (a deliberate curation decision)."""


class _TokenSet(set):
    retracted = None


def stream_submitted_tokens(log_path):
    """Authoritative set of already-submitted tokens, streamed line-by-line (memory-light).

    Applies the same rules as log_hunt_event.project_submitted_surfaces: surface/submitted and
    verdict/recorded(status=submitted) add a token; surface/protection-retracted removes it.
    Only the ~hundreds of relevant tokens are retained, never the 706MB of events. Used to
    confirm a token is really absent (the projected ledger can be stale) before emitting.
    """
    present = _TokenSet()
    retracted = RetractedTokens()
    present.retracted = retracted
    if not os.path.exists(log_path):
        return present
    with open(log_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except Exception:
                continue
            t = ev.get("type")
            p = ev.get("payload", {}) or {}
            if t == "surface/submitted":
                if p.get("token"):
                    present.add(p["token"])
                    retracted.discard(p["token"])
            elif t == "verdict/recorded" and p.get("status") == "submitted":
                tok = p.get("token") or p.get("cue_id")
                if tok:
                    present.add(tok)
                    retracted.discard(tok)
            elif t == "surface/protection-retracted":
                present.discard(p.get("token"))
                if p.get("token"):
                    retracted.add(p["token"])
    return present


def merge_tokens_into_projection(new_entries):
    """Additively add new {token,reason} rows to the projected ledger, preserving every
    existing (possibly hand-curated) row.

    Re-deriving the whole projection from events would REAP curated state -- e.g. the
    retracted blanket standing-protection tokens that
    TestLiveStandingProtectionHasNoRedundantBlankets guards (commit e0b4e24d) -- and
    re-introduce redundant blankets. So this NEVER rebuilds the file. The surface/submitted
    events appended to hunt_events.jsonl keep the new tokens durable for the canonical
    projector; this only makes them visible to the suppressors immediately.
    """
    path = os.path.join(ROOT, SUBMITTED_LEDGER)
    doc = load_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
        doc = projection_header()
        doc["entries"] = []
    present = {e.get("token") for e in doc["entries"] if isinstance(e, dict)}
    added = False
    for ent in new_entries:
        if ent["token"] not in present:
            doc["entries"].append(ent)
            present.add(ent["token"])
            added = True
    if added:
        atomic_write_json(path, doc)


def enforce(now=None):
    now = now if now is not None else time.time()
    log_path = os.path.join(ROOT, HUNT_LOG)
    report = {
        "autorecord": AUTORECORD,
        "scanned": 0,
        "submitted_seen": 0,
        "already_recorded": 0,
        "backfilled": [],
        "unrecorded": [],
        "missing_identity": [],
        "errors": [],
    }

    # Phase 1 (cheap): classify against the small projected ledger.
    ledger_tokens = load_ledger_tokens()
    submitted = []  # (name, pkg_dir, identities, ticket, status, reason)
    for path in find_status_files():
        row = load_json(path)
        if row is None:
            report["errors"].append({"path": os.path.relpath(path, ROOT), "error": "unreadable or invalid JSON"})
            continue
        report["scanned"] += 1
        status = (row.get("status") or "").strip()
        if status not in SUBMITTED_STATUSES:
            continue
        report["submitted_seen"] += 1
        pkg_dir = os.path.dirname(path)
        name = os.path.basename(pkg_dir)
        identities = resolve_identities(pkg_dir, row)
        if not identities:
            report["missing_identity"].append({"package": name, "status": status})
            continue
        submitted.append((name, pkg_dir, identities, resolve_ticket(row), status, row.get("reason") or ""))

    candidates = [s for s in submitted if any(tok not in ledger_tokens for tok in s[2])]

    # Phase 2: only stream the big log if the cheap check found a candidate gap (the
    # projection can be stale, so confirm against the authoritative event stream).
    if candidates:
        present = stream_submitted_tokens(log_path)
        new_entries = []
        for name, pkg_dir, identities, ticket, status, pkg_reason in submitted:
            # A retracted token is a curation decision (e.g. a broad blanket narrowed to the
            # submitted primitive); re-minting it is how narrowed rows silently came back.
            retracted = getattr(present, "retracted", None) or set()
            gap = [tok for tok in identities if tok not in present and tok not in retracted]
            if not gap:
                report["already_recorded"] += 1
                continue
            report["unrecorded"].append({"package": name, "status": status, "tokens": gap, "ticket": ticket})
            if not AUTORECORD:
                continue
            reason = ("auto-recorded: PACKAGE_STATUS.status=%s for %s absent from submitted-surfaces ledger; "
                      "ticket=%s; %s" % (status, name, ticket or "unknown", pkg_reason))
            for tok in gap:
                append_hunt_event_go(log_path, "surface/submitted",
                                     {"token": tok, "surface": identities[-1], "package": name,
                                      "ticket": ticket, "reason": reason})
                present.add(tok)
                new_entries.append({"token": tok, "reason": reason})
                report["backfilled"].append({"package": name, "token": tok, "ticket": ticket})
        if new_entries:
            merge_tokens_into_projection(new_entries)
    else:
        report["already_recorded"] = len(submitted)

    retract_legacy_blankets(log_path, submitted, report)
    return report


AUTORECORD_REASON_PREFIX = "auto-recorded: PACKAGE_STATUS.status="


def retract_legacy_blankets(log_path, submitted, report):
    """Retract bare single-token rows THIS recorder minted, once a precise identity protects them.

    Only rows whose reason carries this recorder's own auto-recorded prefix AND names the package
    are touched; hand-curated rows are never retracted here. Protection is preserved because the
    retraction fires only after the package's scoped identities are in the ledger.
    """
    report.setdefault("retracted", [])
    if not AUTORECORD:
        return
    path = os.path.join(ROOT, SUBMITTED_LEDGER)
    doc = load_json(path)
    if not isinstance(doc, dict) or not isinstance(doc.get("entries"), list):
        return
    by_token = {e.get("token"): e for e in doc["entries"] if isinstance(e, dict)}
    drop = set()
    for name, pkg_dir, identities, _ticket, _status, _reason in submitted:
        if not identities or not all(t in by_token for t in identities):
            continue
        row = load_json(os.path.join(pkg_dir, "PACKAGE_STATUS.json")) or {}
        for tok in legacy_blanket_identities(pkg_dir, row):
            ent = by_token.get(tok)
            reason = (ent or {}).get("reason") or ""
            if not ent or not reason.startswith(AUTORECORD_REASON_PREFIX) or (" %s " % name) not in reason:
                continue
            append_hunt_event_go(log_path, "surface/protection-retracted",
                                 {"token": tok, "reason": "auto-recorded single-token blanket retracted; "
                                  "scoped identities %s protect package %s" % (identities, name)})
            drop.add(tok)
            report["retracted"].append({"package": name, "token": tok, "replaced_by": identities})
    if drop:
        doc["entries"] = [e for e in doc["entries"] if not (isinstance(e, dict) and e.get("token") in drop)]
        atomic_write_json(path, doc)


def summarize(report):
    if report["errors"] and not report["submitted_seen"]:
        return "submitted-surface recording: errors on %d row(s)" % len(report["errors"])
    parts = []
    if report["backfilled"]:
        pkgs = sorted({b["package"] for b in report["backfilled"]})
        parts.append("backfilled %d token(s) for %d submitted package(s) missing from the ledger (top=%s)" % (
            len(report["backfilled"]), len(pkgs), pkgs[0]))
    elif report["unrecorded"]:
        parts.append("%d submitted package(s) absent from the submitted-surfaces ledger (autorecord off; top=%s)" % (
            len(report["unrecorded"]), report["unrecorded"][0]["package"]))
    if report.get("retracted"):
        parts.append("retracted %d auto-recorded single-token blanket(s) now covered by scoped identities" % len(report["retracted"]))
    if report["missing_identity"]:
        parts.append("%d submitted package(s) advertise no typed Lead/surface to key on (top=%s) -- stamp a Lead" % (
            len(report["missing_identity"]), report["missing_identity"][0]["package"]))
    if report["errors"]:
        parts.append("errors on %d row(s)" % len(report["errors"]))
    if not parts:
        return "submitted-surface recording: %d submitted package(s) all recorded" % report["submitted_seen"]
    return "submitted-surface recording: " + "; ".join(parts)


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

#!/usr/bin/env python3
"""Keep the variant-diff target map in step with the advisory feed.

The diff lane can only stage a build pair that exists in
`data/intel/macos_variant_targets.json`. That file is populated on demand, and nothing
ever keyed it off the advisory feed -- so when macOS Tahoe 26.6.2 (25G83) shipped the fix
for CVE-2026-65346, the 25G76 -> 25G83 pair was not merely un-diffed, it was
*unstageable*: 25G83 had no entry at all.

This closes the loop: every macOS release the advisory store knows about gets a resolved
IPSW target row, so an advisory landing is sufficient to make its diff pair runnable.

  --check   report the gap as JSON and exit 0 (no network writes)
  (default) resolve and persist the missing rows
"""
import argparse
import importlib.util
import json
import os
import re
import subprocess
import sys
import time

ROOT = os.environ.get("APPLEWORM_ROOT") or os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STORE = os.path.join(ROOT, "data", "intel", "cve.db")
TARGETS = os.path.join(ROOT, "data", "intel", "macos_variant_targets.json")
RESOLVER = os.path.join(ROOT, "scripts", "appledb-resolve-ipsw.py")
# Versions AppleDB has no restore image for (delta-only security updates). Recorded so
# `--check` stops re-reporting a condition that can never be resolved -- a gate that is
# permanently red is a gate nobody reads.
NO_RESTORE_LEDGER = os.path.join(ROOT, "data", "intel", "variant_target_no_restore_image.json")

# Only real macOS OS releases carry a dyld cache to diff. Safari/Xcode advisories ship no
# IPSW, so demanding a target row for them would keep the gap permanently non-empty.
MACOS_RELEASE_RE = re.compile(r"^macOS\s+(?:Tahoe|Sequoia|Sonoma|Ventura|Monterey)?\s*(\d+(?:\.\d+){0,3})$")


def apple_date_to_unix(raw):
    for fmt in ("%d %b %Y", "%b %d, %Y", "%B %d, %Y"):
        try:
            return int(time.mktime(time.strptime((raw or "").strip(), fmt)))
        except ValueError:
            continue
    return 0


def advisory_versions(window_days):
    if not os.path.exists(STORE):
        return []
    import sqlite3
    con = sqlite3.connect("file:%s?mode=ro" % STORE, uri=True)
    try:
        rows = list(con.execute("SELECT title, release_date FROM apple_advisories"))
    finally:
        con.close()
    cutoff = time.time() - window_days * 86400 if window_days > 0 else 0
    out = {}
    for title, release_date in rows:
        m = MACOS_RELEASE_RE.match((title or "").strip())
        if not m:
            continue
        released = apple_date_to_unix(release_date)
        if released < cutoff:
            continue
        # Keep the newest advisory per version.
        version = m.group(1)
        if version not in out or released > out[version][0]:
            out[version] = (released, title, release_date)
    return [(v, t[1], t[2]) for v, t in sorted(out.items())]


def load_no_restore_ledger():
    if not os.path.exists(NO_RESTORE_LEDGER):
        return {}
    try:
        with open(NO_RESTORE_LEDGER) as fh:
            data = json.load(fh)
    except Exception:
        return {}
    entries = data.get("versions")
    return entries if isinstance(entries, dict) else {}


def save_no_restore_ledger(entries):
    os.makedirs(os.path.dirname(NO_RESTORE_LEDGER), exist_ok=True)
    with open(NO_RESTORE_LEDGER, "w") as fh:
        json.dump({"updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "versions": entries}, fh, indent=1, sort_keys=True)
        fh.write("\n")


def known_versions():
    if not os.path.exists(TARGETS):
        return set()
    try:
        with open(TARGETS) as fh:
            rows = json.load(fh)
    except Exception:
        return set()
    return {str(r.get("version", "")).strip() for r in rows if isinstance(r, dict)}


def resolver_exit_no_serving_producer():
    """The resolver's typed "no restore IPSW or full installer serves this version" exit code, read from the
    resolver itself so the two never drift (single source of truth)."""
    spec = importlib.util.spec_from_file_location("appledb_resolve_ipsw", RESOLVER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.EXIT_NO_SERVING_PRODUCER


def resolve_version(version, timeout=300):
    """Returns (pair, err, no_image). no_image is True only for the resolver's typed no-serving-producer exit."""
    proc = subprocess.run(
        [sys.executable, RESOLVER, "--version", version, "--resolve-build",
         # Newest-build-first, derived from the build. A positional prepend put an
         # older-train row (26.6.2/25G83) above the 27.0 betas and minted an inverted
         # cross-train pair for every consumer that pairs adjacent manifest rows.
         "--manifest", TARGETS, "--position", "sorted"],
        cwd=ROOT, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "unknown error").strip()[:240]
        return None, err, proc.returncode == resolver_exit_no_serving_producer()
    fields = (proc.stdout or "").strip().split("\t")
    pair = fields[0] if fields else ""
    producer = fields[1] if len(fields) > 1 else ""
    if not pair or not producer:
        return None, "resolver returned no persisted IPSW target row for %s: %s" % (
            version, (proc.stdout or "").strip()[:180]), False
    return pair, "", False


def resolve_and_persist(version, timeout=300):
    pair, err, _ = resolve_version(version, timeout)
    return pair, err


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--window-days", type=int, default=180)
    ap.add_argument("--check", action="store_true", help="report the gap without resolving")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    have = known_versions()
    no_restore = load_no_restore_ledger()
    missing = [(v, title, date) for (v, title, date) in advisory_versions(args.window_days)
               if v not in have and v not in no_restore]

    report = {
        "window_days": args.window_days,
        "target_versions": len(have),
        "no_restore_image_known": len(no_restore),
        "missing_count": len(missing),
        "missing": [{"version": v, "title": t, "release_date": d} for v, t, d in missing],
        "resolved": [],
        # Not every security update ships a full restore image: Sonoma/Sequoia point
        # releases are delta-only, so AppleDB has no IPSW to resolve. That is a permanent
        # property of the release, not a pipeline defect -- typing it separately keeps the
        # gate from sitting permanently red on a condition nobody can fix.
        "no_restore_image": [],
        "errors": [],
    }

    if not args.check:
        for version, _title, _date in missing:
            pair, err, no_image = resolve_version(version)
            if no_image:
                report["no_restore_image"].append({"version": version, "reason": err})
                no_restore[version] = {"reason": err, "recorded_at": time.strftime("%Y-%m-%d")}
            elif err:
                report["errors"].append({"version": version, "error": err})
            else:
                report["resolved"].append({"version": version, "pair": pair})
        report["missing_count"] = len(missing) - len(report["resolved"]) - len(report["no_restore_image"])
        if report["no_restore_image"]:
            save_no_restore_ledger(no_restore)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        if not missing:
            print("variant targets current: every macOS advisory in the last %dd has a target row (%d known)"
                  % (args.window_days, len(have)))
        else:
            print("variant targets STALE: %d advisory version(s) have no IPSW target row" % len(missing))
            for v, t, d in missing:
                print("  MISSING %s (%s, %s)" % (v, t, d))
            for r in report["resolved"]:
                print("  resolved %s -> %s" % (r["version"], r["pair"]))
            for n in report["no_restore_image"]:
                print("  no-restore-image %s (delta-only security update; not diffable)" % n["version"])
            for e in report["errors"]:
                print("  ERROR %s: %s" % (e["version"], e["error"]))
    return 2 if report["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())

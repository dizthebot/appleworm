#!/usr/bin/env python3
"""Regression test for the Apple advisory ingest freshness gate.

Scenario under test (the CVE-2026-65346 miss): `apple-cves sync` silently stops running.
The store keeps holding rows and every existing apple-cves audit stays green because they
all measure whether ALREADY-INGESTED rows rot -- none measures whether new advisories are
still arriving. The gate must go CRIT when Apple's index lists a recent advisory the store
never ingested, and must not go quiet just because the network is down.
"""
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def load_self_audit():
    spec = importlib.util.spec_from_file_location("sa_under_test", os.path.join(ROOT, "scripts", "self_audit.py"))
    mod = importlib.util.module_from_spec(spec)
    argv = sys.argv
    sys.argv = ["self_audit.py"]
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.argv = argv
    return mod


def make_fake_mem(root, payload, returncode=0):
    """A stub `bin/appleworm-mem` that answers `apple-cves index-lag -json` with payload."""
    os.makedirs(os.path.join(root, "bin"), exist_ok=True)
    path = os.path.join(root, "bin", "appleworm-mem")
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\n")
        fh.write("cat <<'JSON'\n%s\nJSON\n" % json.dumps(payload))
        fh.write("exit %d\n" % returncode)
    os.chmod(path, 0o755)
    return path


def make_store(root, dates):
    os.makedirs(os.path.join(root, "data", "intel"), exist_ok=True)
    db = os.path.join(root, "data", "intel", "cve.db")
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE apple_advisories (url TEXT PRIMARY KEY, release_date TEXT)")
    for i, d in enumerate(dates):
        con.execute("INSERT INTO apple_advisories VALUES (?, ?)", ("u%d" % i, d))
    con.commit()
    con.close()
    return db


FAILURES = []


def check(name, cond, detail=""):
    if cond:
        print("  ok   %s" % name)
    else:
        print("  FAIL %s %s" % (name, detail))
        FAILURES.append(name)


def main():
    sa = load_self_audit()
    original_root = sa.ROOT

    # 1. The exact miss: index lists 26.6.1 and 26.6.2, store stopped at 26.6.
    with tempfile.TemporaryDirectory() as tmp:
        sa.ROOT = tmp
        make_fake_mem(tmp, {
            "missing_count": 2,
            "stored_releases": 11,
            "newest_stored_release_date": "27 Jul 2026",
            "newest_stored_age_days": 39.0,
            "missing": [
                {"title": "macOS Tahoe 26.6.2", "release_date": "17 Aug 2026", "age_days": 18.0},
                {"title": "macOS Tahoe 26.6.1", "release_date": "06 Aug 2026", "age_days": 29.0},
            ],
        })
        level, key, detail, action = sa.apple_advisory_ingest_freshness()
        check("stale feed is CRIT", level == "CRIT", "got %s" % level)
        check("names the missing release", "26.6.2" in detail, detail)
        check("action names the repair command", "apple-cves sync" in action, action)
        check("action uses all-product scope", "-product all" in action, action)
        check("stable key", key == "apple-advisory-freshness", key)

    # 2. Healthy feed stays quiet -- a permanently-red gate is an ignored gate.
    with tempfile.TemporaryDirectory() as tmp:
        sa.ROOT = tmp
        make_fake_mem(tmp, {
            "missing_count": 0,
            "stored_releases": 21,
            "newest_stored_release_date": "18 Aug 2026",
            "newest_stored_age_days": 17.0,
            "missing": [],
        })
        level, _key, detail, action = sa.apple_advisory_ingest_freshness()
        check("current feed is OK", level == "OK", "got %s" % level)
        check("no action when current", action == "", action)

    # 3. Backfilling ancient history is not a defect: only the recency window counts.
    #    (index-lag reports those separately as missing_outside_window.)
    with tempfile.TemporaryDirectory() as tmp:
        sa.ROOT = tmp
        make_fake_mem(tmp, {
            "missing_count": 0,
            "missing_outside_window": 87,
            "stored_releases": 21,
            "newest_stored_release_date": "18 Aug 2026",
            "newest_stored_age_days": 17.0,
            "missing": [],
        })
        level, _key, _detail, _action = sa.apple_advisory_ingest_freshness()
        check("historical backlog alone is OK", level == "OK", "got %s" % level)

    # 4. Network failure must not silence a genuinely dead sync.
    with tempfile.TemporaryDirectory() as tmp:
        sa.ROOT = tmp
        make_fake_mem(tmp, {}, returncode=1)
        old = time.strftime("%d %b %Y", time.localtime(time.time() - 120 * 86400))
        make_store(tmp, [old])
        level, _key, detail, action = sa.apple_advisory_ingest_freshness()
        check("offline + stale store is WARN", level == "WARN", "got %s (%s)" % (level, detail))
        check("offline WARN carries a retry action", bool(action), action)

    # 5. Network failure with a fresh store degrades to SKIP, not a false alarm.
    with tempfile.TemporaryDirectory() as tmp:
        sa.ROOT = tmp
        make_fake_mem(tmp, {}, returncode=1)
        recent = time.strftime("%d %b %Y", time.localtime(time.time() - 3 * 86400))
        make_store(tmp, [recent])
        level, _key, detail, _action = sa.apple_advisory_ingest_freshness()
        check("offline + fresh store is SKIP", level == "SKIP", "got %s (%s)" % (level, detail))

    sa.ROOT = original_root

    # 6. The gate is wired into the audit body, not merely defined.
    body = open(os.path.join(ROOT, "scripts", "self_audit.py")).read()
    check("registered in the audit run", body.count("apple_advisory_ingest_freshness()") == 1, "call site missing")

    if FAILURES:
        print("\nFAILED: %s" % ", ".join(FAILURES))
        return 1
    print("\nall advisory-freshness checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())

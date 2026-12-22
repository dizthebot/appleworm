#!/usr/bin/env python3
"""
Offline incomplete-fix back-version scanner enforcer (runs from self_audit.py).

AGENTS.md goal ("fix avhs structurally so we're set up to find these going back
versions"): a security-relevant REPLACE-TYPE fix whose vulnerable byte signature
survives in a post-fix ("expect_absent") build is an incomplete-fix 0-day candidate
-- a statically-embedded or cross-branch copy Apple missed. This enforcer runs the
manifest-driven byte-signature batch scan (scripts/incomplete_fix_batch.py) across
every cached back-version kernelcache on a slow interval and SURFACES any surviving
OLD-signature copy as a high-priority candidate for operator/overseer confirmation
+ research-intel seeding.

Non-hunt-path: reads only the manifest + cached kernelcaches under work/variant-kernel/,
so it never touches the live hunter/differ (satisfies "improvements must not interrupt
hunting"). Best-effort: always exits 0 and conveys status via JSON (ok / candidate /
error / skip) so a scan failure never crashes self_audit. Scope is NARROW (replace-type
codec/parser fixes with embedded duplicated byte-sigs); pure guard-ADDITIONS are not
byte-scannable and are excluded at manifest-population time.
"""
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BATCH = os.path.join(ROOT, "scripts", "incomplete_fix_batch.py")
MANIFEST = os.path.join(ROOT, "data", "incomplete_fix_signatures.json")
CANDIDATES_LOG = os.path.join(ROOT, "data", "learning", "incomplete_fix_candidates.jsonl")


def emit(status, summary, candidates=None):
    print(json.dumps({"status": status, "summary": summary, "candidates": candidates or []}, indent=2))
    print(summary, file=sys.stderr)
    sys.exit(0)


def load_seen():
    seen = set()
    try:
        with open(CANDIDATES_LOG) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                    seen.add((r.get("cve"), r.get("build"), r.get("image")))
                except Exception:
                    pass
    except FileNotFoundError:
        pass
    return seen


def main():
    if not os.path.exists(BATCH):
        emit("skip", "incomplete-fix batch scanner missing: %s" % BATCH)
    if not os.path.exists(MANIFEST):
        emit("skip", "incomplete-fix manifest missing: %s" % MANIFEST)
    try:
        timeout = int(float(os.environ.get("APPLEWORM_INCOMPLETE_FIX_SCAN_TIMEOUT_SEC", "300")))
    except Exception:
        timeout = 300
    try:
        proc = subprocess.run(
            [sys.executable, "-I", BATCH, "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        emit("error", "incomplete-fix scan timed out after %ss (transient; retry next interval)" % timeout)
    except Exception as e:
        emit("error", "incomplete-fix scan exception: %s" % e)

    if proc.returncode == 2:
        tail = ((proc.stderr or proc.stdout or "").strip().splitlines() or [""])
        emit("error", "incomplete-fix batch scanner usage/error: %s" % tail[-1])

    try:
        data = json.loads(proc.stdout or "[]")
    except Exception:
        if proc.returncode == 3:
            emit("candidate", "incomplete-fix scanner reported candidate(s) (exit 3) but JSON unparseable; inspect manually", [])
        emit("error", "incomplete-fix scanner JSON unparseable (exit %d)" % proc.returncode)

    entries = data if isinstance(data, list) else data.get("results", data.get("entries", []))
    cands = []
    for e in (entries or []):
        if not isinstance(e, dict):
            continue
        cve = e.get("cve")
        label = e.get("label", "")
        for c in (e.get("incomplete_fix_candidates") or []):
            cands.append({"cve": cve, "label": label, "build": c.get("build"), "image": c.get("image"), "count": c.get("count")})

    if not cands:
        if proc.returncode == 3:
            emit("candidate", "incomplete-fix scanner exit 3 but no candidates parsed from JSON; inspect manually", [])
        emit("ok", "incomplete-fix back-version scan clean (manifest scanned; no surviving OLD-sig in any expect_absent build)")

    seen = load_seen()
    new = [c for c in cands if (c["cve"], c["build"], c["image"]) not in seen]
    try:
        os.makedirs(os.path.dirname(CANDIDATES_LOG), exist_ok=True)
        with open(CANDIDATES_LOG, "a") as f:
            for c in new:
                row = dict(c)
                row["detected_ts"] = int(time.time())
                f.write(json.dumps(row) + "\n")
    except Exception as e:
        emit("candidate", "incomplete-fix CANDIDATE(S) found but failed to record (%s): %s" % (e, json.dumps(cands)), cands)

    summary = "INCOMPLETE-FIX 0-day CANDIDATE(S): %d (%d new) -- post-fix build still carries OLD vulnerable sig; confirm byte-sig + seed priority>=100 lead: %s" % (
        len(cands), len(new), ", ".join("%s@%s/%s" % (c["cve"], c["build"], c["image"]) for c in cands[:5]))
    emit("candidate", summary, cands)


if __name__ == "__main__":
    main()

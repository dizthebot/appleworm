#!/usr/bin/env python3
"""
Offline incomplete-fix back-version scanner enforcer (runs from self_audit.py).

AGENTS.md goal ("fix avhs structurally so we're set up to find these going back
versions"): a security-relevant REPLACE-TYPE fix whose vulnerable byte signature
survives in a post-fix ("expect_absent") build is an incomplete-fix 0-day candidate
-- a statically-embedded or cross-branch copy Apple missed.

Two phases, both best-effort, both offline (never touch the live hunter/differ):

  1. MANIFEST phase  -- scripts/incomplete_fix_batch.py over data/incomplete_fix_signatures.json:
     hand/seed-populated replace-type byte signatures (e.g. embedded libcompression lzfse)
     scanned across every cached back-version kernelcache.

  2. LEAVES phase (auto-population) -- drains data/learning/patched_function_leaves.jsonl,
     which scripts/kernel-func-diff.py appends to on every symbolized kernel diff (symbol +
     full kext + old/new build). For each un-processed leaf whose old & new kernelcaches are
     cached under work/variant-kernel/, it runs scripts/incomplete_fix_from_diff.py to extract
     the replace-type OLD signature and scan every cached build for a surviving copy. This
     closes the loop: every diffed kernel leaf is automatically back-version scanned, no manual
     manifest seeding required. Bounded per tick (max-per-tick x leaf-timeout, plus a wall-clock
     budget) so a backlog drains across ticks without ever stalling self_audit.

Non-hunt-path: reads only manifests, the leaf feed, and cached kernelcaches under
work/variant-kernel/ (satisfies "improvements must not interrupt hunting"). Best-effort:
always exits 0 and conveys status via JSON (ok / candidate / error / skip). Scope is NARROW
(replace-type fixes with a distinctive >=16-byte OLD run; from_diff self-skips non-distinctive
/ pure-insert changes), and every surfaced candidate is for operator/overseer CONFIRMATION
before any research-intel seeding -- benign-but-incompletely-applied churn is caught there.
"""
import glob
import json
import os
import re
import subprocess
import sys
import time

# Build id like "25F84" / "26C5056a" -> comparable tuple (major, letter, number, suffix),
# numeric-aware so 25F71 < 25F84 < 25F100 < 25G1 (pure lexicographic mis-sorts the number).
_BUILD_RE = re.compile(r"^(\d+)([A-Za-z])(\d+)([a-z]*)$")


def _build_tuple(b):
    m = _BUILD_RE.match((b or "").strip())
    if not m:
        return None
    return (int(m.group(1)), m.group(2).upper(), int(m.group(3)), m.group(4))


def _is_release(b):
    """True for a shipping RELEASE build, False for a beta/seed. macOS release builds have a low
    build number and no lowercase suffix (26A428, 26B118, 26C62, 26C91); seeds/betas have a 4-5
    digit number and usually a trailing lowercase letter (26A5388g, 26C5035r, 26D5036g). An
    incomplete-fix only makes sense when the FIX landed in a shipping release: a change that
    appears only in a seed and is absent later is a seed-branch artifact, not a missed fix."""
    t = _build_tuple(b)
    if not t:
        return False
    _major, _letter, num, suffix = t
    return not suffix and num < 1000


def _carried_builds(stdout):
    """Parse from_diff's '  <build> : <n> image(s)' lines into a list of build ids."""
    out = []
    for line in (stdout or "").splitlines():
        m = re.match(r"^\s+(\S+)\s*:\s*\d+\s+image", line)
        if m:
            out.append(m.group(1))
    return out

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BATCH = os.path.join(ROOT, "scripts", "incomplete_fix_batch.py")
FROM_DIFF = os.path.join(ROOT, "scripts", "incomplete_fix_from_diff.py")
MANIFEST = os.path.join(ROOT, "data", "incomplete_fix_signatures.json")
CANDIDATES_LOG = os.path.join(ROOT, "data", "learning", "incomplete_fix_candidates.jsonl")
LEAVES = os.path.join(ROOT, "data", "learning", "patched_function_leaves.jsonl")
LEAVES_PROCESSED = os.path.join(ROOT, "data", "learning", "incomplete_fix_leaves_processed.json")
VK_ROOT = os.path.join(ROOT, "work", "variant-kernel")


def _env_int(name, default):
    try:
        return int(float(os.environ.get(name, str(default))))
    except Exception:
        return default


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
                    seen.add((r.get("cve"), r.get("build"), r.get("image"), r.get("symbol")))
                except Exception:
                    pass
    except FileNotFoundError:
        pass
    return seen


def scan_manifest(timeout):
    """Phase 1: manifest byte-signature batch scan. Returns (status, summary, candidates)."""
    if not os.path.exists(BATCH):
        return ("skip", "manifest phase skipped: batch scanner missing", [])
    if not os.path.exists(MANIFEST):
        return ("skip", "manifest phase skipped: manifest missing", [])
    try:
        proc = subprocess.run(
            [sys.executable, "-I", BATCH, "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ("error", "manifest scan timed out after %ss (transient)" % timeout, [])
    except Exception as e:
        return ("error", "manifest scan exception: %s" % e, [])

    if proc.returncode == 2:
        tail = ((proc.stderr or proc.stdout or "").strip().splitlines() or [""])
        return ("error", "manifest batch usage/error: %s" % tail[-1], [])
    try:
        data = json.loads(proc.stdout or "[]")
    except Exception:
        if proc.returncode == 3:
            return ("candidate", "manifest scanner exit 3 but JSON unparseable; inspect manually", [])
        return ("error", "manifest scanner JSON unparseable (exit %d)" % proc.returncode, [])

    entries = data if isinstance(data, list) else data.get("results", data.get("entries", []))
    cands = []
    for e in (entries or []):
        if not isinstance(e, dict):
            continue
        cve = e.get("cve")
        label = e.get("label", "")
        for c in (e.get("incomplete_fix_candidates") or []):
            cands.append({"source": "manifest", "cve": cve, "label": label,
                          "build": c.get("build"), "image": c.get("image"), "count": c.get("count")})
    if cands:
        return ("candidate", "manifest: %d surviving OLD-sig candidate(s)" % len(cands), cands)
    return ("ok", "manifest clean (no surviving OLD-sig in any expect_absent build)", [])


def resolve_kc(build, device=""):
    """Path to the cached kernelcache for a build, constrained to the leaf's DEVICE target.
    Cached kernelcaches mix devices (Mac13,1_2 vs Mac17,10_11...); comparing across devices is
    garbage, so a leaf is only scanned against same-device kernelcaches."""
    if not build:
        return None
    pat = ("kernelcache.release.%s*" % device) if device else "kernelcache.release.*"
    # Default-open over BOTH cache layouts: <build>/<build>__MacOS/kernelcache.* and the direct
    # <build>/kernelcache.* layout (older point-release extractions). Skipping a layout silently
    # drops whole builds from coverage.
    hits = sorted(glob.glob(os.path.join(VK_ROOT, build, "*", pat))
                  + glob.glob(os.path.join(VK_ROOT, build, pat)))
    hits = [h for h in hits if not h.endswith((".bak", ".tmp", ".a2s"))]
    return hits[0] if hits else None


def latest_build_with_device(device, major=None):
    """Newest cached build (by numeric-aware tuple) that carries this device's kernelcache. When
    `major` is given, restrict to builds of that numeric OS major -- an incomplete fix is judged
    against the newest build of the SAME major as the fix, not a later major that forked from a
    different baseline (cross-major carryover is not an incomplete fix of THIS fix)."""
    pat = ("kernelcache.release.%s*" % device) if device else "kernelcache.release.*"
    builds = []
    for d in glob.glob(os.path.join(VK_ROOT, "*")):
        b = os.path.basename(d)
        t = _build_tuple(b)
        if not t or (major is not None and t[0] != major):
            continue
        if glob.glob(os.path.join(d, "*", pat)) or glob.glob(os.path.join(d, pat)):
            builds.append(b)
    return max(builds, key=_build_tuple) if builds else None


def _leaf_key(r):
    return "|".join([str(r.get("entry", "")), str(r.get("symbol", "")),
                     str(r.get("old_build", "")), str(r.get("new_build", ""))])


def load_processed():
    try:
        with open(LEAVES_PROCESSED) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def scan_leaves(max_per_tick, leaf_timeout, wall_budget):
    """Phase 2: drain the kernel-leaf feed through incomplete_fix_from_diff.py.

    Returns (status, summary, candidates). Each leaf is attempted once (marked processed with
    a status), bounded by max_per_tick and an overall wall-clock budget.
    """
    if not os.path.exists(FROM_DIFF):
        return ("skip", "leaves phase skipped: from_diff scanner missing", [])
    if not os.path.exists(LEAVES):
        return ("ok", "leaves phase: no leaf feed yet (0 diffed leaves queued)", [])

    # Read + dedup the feed (producer appends, so duplicates are expected).
    leaves = {}
    try:
        with open(LEAVES) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    r = json.loads(line)
                except Exception:
                    continue
                if r.get("symbol") and r.get("entry") and r.get("old_build") and r.get("new_build"):
                    leaves[_leaf_key(r)] = r
    except Exception as e:
        return ("error", "leaves phase: feed unreadable: %s" % e, [])

    # Newest cached build (per DEVICE) is the "current" reference, computed per leaf below: an
    # incomplete-fix only matters if the OLD vulnerable bytes survive in the newest same-device
    # build; survival only in an intermediate seed/release is branch divergence, not a current vuln.
    processed = load_processed()
    pending = [(k, r) for k, r in leaves.items() if k not in processed]
    if not pending and not leaves:
        return ("ok", "leaves phase: feed empty", [])
    if not pending:
        return ("ok", "leaves phase: all %d queued leaves already scanned" % len(leaves), [])

    cands = []
    attempted = 0
    no_kc = 0
    errors = 0
    started = time.time()
    for k, r in pending:
        if attempted >= max_per_tick:
            break
        if time.time() - started >= wall_budget:
            break
        sym = r["symbol"]
        entry = r["entry"]
        ob, nb = r["old_build"], r["new_build"]
        dev = r.get("device", "")
        old_kc = resolve_kc(ob, dev)
        new_kc = resolve_kc(nb, dev)
        if not old_kc or not new_kc:
            # Build(s) not cached now; mark processed so the tick budget is not starved by
            # never-cached pairs. A genuinely new pair re-emits under a new key if it caches later.
            processed[k] = {"status": "no_kc", "ts": int(time.time()),
                            "missing": [b for b, p in ((ob, old_kc), (nb, new_kc)) if not p]}
            no_kc += 1
            continue
        attempted += 1
        try:
            cmd = [sys.executable, "-I", FROM_DIFF, "--old-kc", old_kc, "--new-kc", new_kc,
                   "--symbol", sym, "--entry", entry]
            if dev:
                cmd += ["--image-glob", "kernelcache.release.%s*" % dev]
            proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, timeout=leaf_timeout)
        except subprocess.TimeoutExpired:
            # Transient; do NOT mark processed, so it retries next tick (bounded by cap).
            errors += 1
            continue
        except Exception:
            errors += 1
            continue
        if proc.returncode == 0:
            # from_diff extracted a distinctive OLD sig and scanned every cached build. It prints
            # the builds still carrying the sig and leaves the verdict to the caller: a build at or
            # AFTER the fix build (new_build) that still carries the OLD bytes = incomplete-fix.
            carried = _carried_builds(proc.stdout)
            nbt = _build_tuple(nb)
            fix_major = nbt[0] if nbt else None
            # Same-major incomplete-fix: a fix in OS major X is "incomplete" only if the OLD bytes
            # survive in a LATER build of the SAME major X. Survival ONLY in a different major (e.g.
            # a 15.6.1/25G fix's OLD sig reappearing in 26.0/26A -- that major forked from a
            # different baseline or rewrote the leaf) is cross-major carryover, not an incomplete fix
            # of THIS fix. Judged against the newest SAME-MAJOR build, never a later major.
            newer = sorted({cb for cb in carried if _build_tuple(cb) and nbt
                            and _build_tuple(cb)[0] == fix_major and _build_tuple(cb) >= nbt})
            cross_major = sorted({cb for cb in carried if _build_tuple(cb) and nbt
                                  and _build_tuple(cb)[0] != fix_major and _build_tuple(cb) > nbt})
            # Current-vuln signal: OLD sig survives in the NEWEST SAME-MAJOR build, strictly newer
            # than the fix. Survival only in intermediate same-major builds = branch divergence
            # (seed/release interleave) -> stale_branch; only in a later major -> cross_major_carryover.
            latest_build = latest_build_with_device(dev, fix_major)
            current_vuln = bool(
                latest_build and latest_build in carried
                and _build_tuple(latest_build) and nbt and _build_tuple(latest_build) > nbt)
            if newer and current_vuln and _is_release(nb):
                # Fix landed in a shipping RELEASE and the OLD bytes still run in the newest build.
                conf = "high" if _is_release(ob) else "medium"
                cands.append({"source": "leaf-diff", "cve": None, "confidence": conf,
                              "symbol": sym, "entry": entry, "image": entry,
                              "build": latest_build, "old_build": ob, "new_build": nb,
                              "survives_in": newer,
                              "detail": "OLD sig (changed %s->%s, fix in a RELEASE) survives in NEWEST build %s (all newer carrying it: %s) -- TRIAGE: confirm the %s->%s change was a security fix and %s genuinely runs the old bytes" % (
                                  ob, nb, latest_build, ", ".join(newer), ob, nb, latest_build)})
                processed[k] = {"status": "candidate", "confidence": conf, "newer": newer, "latest": latest_build, "ts": int(time.time())}
            elif newer and current_vuln:
                # Survives in newest same-major, but the FIX build is a seed/beta -> non-propagation
                # is a seed-branch artifact, not a missed shipping fix. Not a candidate.
                processed[k] = {"status": "seed_fix", "newer": newer, "ts": int(time.time())}
            elif newer:
                processed[k] = {"status": "stale_branch", "newer": newer, "ts": int(time.time())}
            elif cross_major:
                # OLD sig gone from the whole same-major line after the fix, reappears only in a
                # later major. Recorded (not silently dropped) for optional own-major RE of that
                # major, but NOT a candidate: it is not an incomplete fix of THIS fix.
                processed[k] = {"status": "cross_major_carryover", "cross_major": cross_major, "ts": int(time.time())}
            else:
                processed[k] = {"status": "clean", "carried": carried, "ts": int(time.time())}
        elif proc.returncode == 2:
            # Expected non-signal: the changed OLD run is <16B (not distinctive) or disass could
            # not isolate the symbol. Not an error, not a candidate.
            processed[k] = {"status": "skip", "rc": 2, "ts": int(time.time())}
        else:
            processed[k] = {"status": "err", "rc": proc.returncode, "ts": int(time.time())}

    try:
        os.makedirs(os.path.dirname(LEAVES_PROCESSED), exist_ok=True)
        with open(LEAVES_PROCESSED, "w") as f:
            json.dump(processed, f)
    except Exception:
        pass

    remaining = sum(1 for k in leaves if k not in processed)
    base = "leaves: %d queued, %d scanned this tick (%d no-kc, %d transient-err), %d remaining" % (
        len(leaves), attempted, no_kc, errors, remaining)
    if cands:
        return ("candidate", "%d surviving OLD-sig leaf candidate(s); %s" % (len(cands), base), cands)
    return ("ok", base, [])


def main():
    mf_timeout = _env_int("APPLEWORM_INCOMPLETE_FIX_SCAN_TIMEOUT_SEC", 180)
    max_per_tick = _env_int("APPLEWORM_INCOMPLETE_FIX_LEAVES_MAX_PER_TICK", 4)
    leaf_timeout = _env_int("APPLEWORM_INCOMPLETE_FIX_LEAVES_LEAF_TIMEOUT_SEC", 60)
    wall_budget = _env_int("APPLEWORM_INCOMPLETE_FIX_LEAVES_WALL_BUDGET_SEC", 150)

    mf_status, mf_summary, mf_cands = scan_manifest(mf_timeout)
    lv_status, lv_summary, lv_cands = scan_leaves(max_per_tick, leaf_timeout, wall_budget)

    all_cands = (mf_cands or []) + (lv_cands or [])

    # Record NEW candidates (dedup against the shared candidates log).
    if all_cands:
        seen = load_seen()
        new = []
        for c in all_cands:
            key = (c.get("cve"), c.get("build"), c.get("image"), c.get("symbol"))
            if key in seen:
                continue
            seen.add(key)  # dedup within this batch too, not just against the log
            new.append(c)
        try:
            os.makedirs(os.path.dirname(CANDIDATES_LOG), exist_ok=True)
            with open(CANDIDATES_LOG, "a") as f:
                for c in new:
                    row = dict(c)
                    row["detected_ts"] = int(time.time())
                    f.write(json.dumps(row) + "\n")
        except Exception:
            pass

    # Combined status: candidate > error > skip > ok.
    order = {"candidate": 3, "error": 2, "skip": 1, "ok": 0}
    status = mf_status if order.get(mf_status, 0) >= order.get(lv_status, 0) else lv_status
    summary = "incomplete-fix scan | %s | %s" % (mf_summary, lv_summary)
    if all_cands:
        summary = "INCOMPLETE-FIX 0-day CANDIDATE(S): %d -- confirm byte-sig + seed priority>=100 lead. %s" % (
            len(all_cands), summary)

    print(json.dumps({"status": status, "summary": summary, "candidates": all_cands}, indent=2))
    print(summary, file=sys.stderr)
    sys.exit(0)


if __name__ == "__main__":
    main()

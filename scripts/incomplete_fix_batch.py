#!/usr/bin/env python3
"""Batch incomplete-fix hunter.

For each signature in the manifest, scan every cached build kernelcache for
surviving OLD (vulnerable) copies. A build listed in `expect_absent` (the fix
build + every later/other supported branch that must carry the fix) that STILL
contains the OLD signature is an incomplete-fix 0-day candidate: a copy Apple
missed (cross-copy) or a branch Apple didn't backport to (cross-branch).

Manifest: data/incomplete_fix_signatures.json -- a list of:
  {"cve","label","old_sig_hex","fix_build","expect_absent":[builds],"note"}
Populate it from the differ's mem-safety fix leaves (see the overseer wire-in
request). Seeded with CVE-2026-112411 (validated clean 2026-12-22).

Exit: 0 clean/informational; 3 incomplete-fix candidate found; 2 usage/error.
"""
import argparse, glob, json, os, sys


def count_sig(path, sig):
    try:
        return open(path, "rb").read().count(sig)
    except Exception:
        return -1


def scan_sig(old, kernel_root, image_glob):
    rows = []
    for bd in sorted(glob.glob(os.path.join(kernel_root, "*"))):
        if not os.path.isdir(bd):
            continue
        b = os.path.basename(bd)
        if b == "diff":
            continue
        base = os.path.join(bd, b + "__MacOS")
        for k in sorted(glob.glob(os.path.join(base, image_glob))):
            if k.endswith(".a2s"):
                continue
            n = count_sig(k, old)
            if n > 0:
                rows.append((b, os.path.basename(k), n))
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", default="data/incomplete_fix_signatures.json")
    ap.add_argument("--kernel-root", default="work/variant-kernel")
    ap.add_argument("--image-glob", default="kernelcache.release.*")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        entries = json.load(open(a.manifest))
    except Exception as e:
        print("manifest load failed: %s" % e, file=sys.stderr)
        return 2
    out = []
    any_cand = False
    for e in entries:
        try:
            old = bytes.fromhex(e["old_sig_hex"].replace(" ", ""))
        except (KeyError, ValueError):
            print("skip (bad old_sig_hex): %s" % e.get("cve"), file=sys.stderr)
            continue
        if len(old) < 8:
            print("skip (sig < 8 bytes): %s" % e.get("cve"), file=sys.stderr)
            continue
        rows = scan_sig(old, a.kernel_root, a.image_glob)
        expect = set(e.get("expect_absent", []))
        cands = [r for r in rows if r[0] in expect]
        if cands:
            any_cand = True
        out.append({
            "cve": e.get("cve"), "label": e.get("label"), "fix_build": e.get("fix_build", ""),
            "present_builds": [{"build": r[0], "image": r[1], "count": r[2]} for r in rows],
            "incomplete_fix_candidates": [{"build": r[0], "image": r[1], "count": r[2]} for r in cands],
        })
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        for o in out:
            print("[%s] %s  fix_build=%s" % (o["cve"], o["label"], o["fix_build"]))
            cset = set((c["build"], c["image"]) for c in o["incomplete_fix_candidates"])
            for p in o["present_builds"]:
                flag = "  <== INCOMPLETE-FIX CANDIDATE (must be patched, still vulnerable)" if (p["build"], p["image"]) in cset else ""
                print("    OLD-SIG x%d  %s/%s%s" % (p["count"], p["build"], p["image"], flag))
            if not o["present_builds"]:
                print("    (OLD-SIG not found in any cached build)")
        if any_cand:
            print("\nINCOMPLETE-FIX CANDIDATE(S) FOUND -- a supported/post-fix build still carries the vulnerable copy")
    return 3 if any_cand else 0


if __name__ == "__main__":
    sys.exit(main())

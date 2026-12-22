#!/usr/bin/env python3
"""incomplete_fix_scan.py - detect incomplete cross-copy fixes across builds.

Given the OLD (vulnerable) byte signature of a patched leaf, scan every cached
build's kernelcaches (all device variants) for surviving copies. Any build that
must be patched (--expect-absent) yet still contains the OLD signature is an
incomplete-fix 0-day candidate: a statically-embedded copy Apple missed.

Generalizes the manual CVE-2026-112411 cross-copy check. libcompression lzfse
is embedded in many kernel images; a complete fix lands in all of them. An exact
byte match is register-specific; pass a short, stable core idiom to widen reach.

Usage:
  incomplete_fix_scan.py --old-sig HEX [--new-sig HEX] \
      [--expect-absent BUILD[,BUILD...]] [--builds BUILD[,BUILD...]] \
      [--kernel-root DIR] [--json]
Exit: 0 clean/informational; 3 incomplete-fix candidate found; 2 usage/error.
"""
import argparse, glob, json, os, sys


def count_sig(path, sig):
    try:
        return open(path, "rb").read().count(sig)
    except Exception:
        return -1


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old-sig", required=True, help="OLD vulnerable byte signature, hex")
    ap.add_argument("--new-sig", help="fixed signature, hex (optional sanity)")
    ap.add_argument("--expect-absent", default="", help="comma builds that MUST NOT contain OLD-SIG (post-fix)")
    ap.add_argument("--builds", default="", help="comma builds to scan (default: all cached)")
    ap.add_argument("--kernel-root", default="work/variant-kernel")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    try:
        old = bytes.fromhex(a.old_sig.replace(" ", ""))
    except ValueError:
        print("bad --old-sig hex", file=sys.stderr)
        return 2
    new = bytes.fromhex(a.new_sig.replace(" ", "")) if a.new_sig else None
    if len(old) < 8:
        print("refusing --old-sig < 8 bytes (too many false positives)", file=sys.stderr)
        return 2
    expect_absent = set(b for b in a.expect_absent.split(",") if b)
    only = set(b for b in a.builds.split(",") if b)
    builds = sorted(os.path.basename(p) for p in glob.glob(os.path.join(a.kernel_root, "*"))
                    if os.path.isdir(p) and os.path.basename(p) != "diff")
    if only:
        builds = [b for b in builds if b in only]
    rows = []
    candidates = []
    for b in builds:
        base = os.path.join(a.kernel_root, b, b + "__MacOS")
        kcs = [k for k in sorted(glob.glob(os.path.join(base, "kernelcache.release.*"))) if not k.endswith(".a2s")]
        for k in kcs:
            n = count_sig(k, old)
            if n <= 0:
                continue
            nn = count_sig(k, new) if new else None
            row = {"build": b, "image": os.path.basename(k), "old_sig": n, "new_sig": nn}
            rows.append(row)
            if b in expect_absent:
                candidates.append(row)
    out = {"old_sig_bytes": len(old), "rows": rows, "incomplete_fix_candidates": candidates}
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        for r in rows:
            flag = "  <== INCOMPLETE-FIX CANDIDATE (post-fix build still vulnerable)" if r in candidates else ""
            ns = (" new_sig=%s" % r["new_sig"]) if new else ""
            print("OLD-SIG x%d%s  %s/%s%s" % (r["old_sig"], ns, r["build"], r["image"], flag))
        if not rows:
            print("OLD-SIG not found in any scanned kernelcache")
        if candidates:
            print("\n%d INCOMPLETE-FIX CANDIDATE(S) - a copy survives on a build that must be patched" % len(candidates))
    return 3 if candidates else 0


if __name__ == "__main__":
    sys.exit(main())

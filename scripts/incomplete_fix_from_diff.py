#!/usr/bin/env python3
"""Bridge: a changed function in a build pair -> incomplete-fix cross-build scan.

Given an old + new kernelcache and a changed function symbol, re-disassembles the
function in both (ipsw macho disass -s <symbol>), normalized-diffs them, extracts the
raw bytes of the OLD (vulnerable) changed block -- restricted to LOCATION-INDEPENDENT
instructions (no adrp/adr/b/bl/b.cond/cbz/cbnz/tbz/tbnz/literal-load, whose bytes vary
by address) so the signature matches the same code at any address / in any copy -- and
scans every cached build for surviving copies. A post-fix build still carrying the OLD
signature = incomplete-fix 0-day candidate (missed copy or missed backport).

This is the self-populating front end for incomplete_fix_scan/_batch: it turns a
differ-identified changed leaf into a scannable signature with no hand RE.

Exit: 0 scan ran (see output for candidates); 2 usage/disass/too-small.
"""
import argparse, glob, os, re, subprocess, sys

PC_REL = re.compile(r"^(adrp|adr|b|bl|br|blr|b\.[a-z]+|cbz|cbnz|tbz|tbnz)\b")
LINE = re.compile(r"^0x[0-9a-f]+:\s+((?:[0-9a-f]{2} ){3}[0-9a-f]{2})\s+(\S.*)$")


def disass(kc, entry, symbol):
    cmd = ["ipsw", "macho", "disass", kc, "--fileset-entry", entry, "-s", symbol, "-q"]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return r.stdout


def parse(dump):
    rows = []
    for ln in dump.splitlines():
        m = LINE.match(ln)
        if not m:
            continue
        raw = m.group(1).replace(" ", "")
        text = m.group(2).split(";")[0].strip()
        mnem = re.sub(r"0x[0-9a-f]+", "0xA", text)
        mnem = re.sub(r"#-?0x[0-9a-f]+", "#N", mnem)
        mnem = re.sub(r"#-?[0-9]+", "#N", mnem)
        op = text.split()[0] if text.split() else ""
        rows.append((raw, mnem, op))
    return rows


def longest_locindep_run(block):
    """Longest contiguous sub-run of location-independent instructions in a changed block."""
    best, cur = [], []
    for r in block:
        if PC_REL.match(r[2]):
            if len(cur) > len(best):
                best = cur
            cur = []
        else:
            cur.append(r)
    if len(cur) > len(best):
        best = cur
    return best


def changed_old_blocks(old, new):
    import difflib
    sm = difflib.SequenceMatcher(None, [r[1] for r in old], [r[1] for r in new])
    blocks = []
    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("delete", "replace"):
            blocks.append(old[i1:i2])
    return blocks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--old-kc", required=True)
    ap.add_argument("--new-kc", required=True)
    ap.add_argument("--symbol", required=True)
    ap.add_argument("--entry", default="com.apple.kernel")
    ap.add_argument("--kernel-root", default="work/variant-kernel")
    ap.add_argument("--image-glob", default="kernelcache.release.*")
    ap.add_argument("--min-bytes", type=int, default=16)
    a = ap.parse_args()

    o = parse(disass(a.old_kc, a.entry, a.symbol))
    n = parse(disass(a.new_kc, a.entry, a.symbol))
    if not o or not n:
        print("disass failed (old=%d new=%d instrs) -- bad symbol/entry/kc?" % (len(o), len(n)), file=sys.stderr)
        return 2
    # pick the location-independent run from the largest changed OLD block
    cand = []
    for blk in changed_old_blocks(o, n):
        run = longest_locindep_run(blk)
        if len(run) > len(cand):
            cand = run
    sig = bytes.fromhex("".join(r[0] for r in cand))
    if len(sig) < a.min_bytes:
        print("sym=%s old=%d new=%d: largest location-independent changed OLD run = %d bytes (<%d) -- not distinctive, skip" % (
            a.symbol, len(o), len(n), len(sig), a.min_bytes), file=sys.stderr)
        return 2
    # Distinctiveness gate: a homogeneous store run (memset / bzero / struct-zero idiom) is not
    # distinctive security logic. A function prologue often zeroes a fixed local buffer with an
    # unrolled stp sequence whose inline-vs-memset-call codegen varies between builds INDEPENDENT
    # of the security logic, so its survival is a codegen phantom, not an incomplete fix (lost on
    # AppleBCMWLANCore::parseAMPDUStatsGlobalContainer: a 512B prologue stp q0,q0 zeroing).
    _ops = [r[2] for r in cand]
    _stores = {"str", "stp", "stur", "stnp", "strb", "strh"}
    if _ops:
        _dom = max(set(_ops), key=_ops.count)
        if _dom in _stores and _ops.count(_dom) / len(_ops) >= 0.75:
            print("sym=%s: changed-run is a homogeneous %s store idiom (memset/zero), not distinctive logic -- skip" % (a.symbol, _dom), file=sys.stderr)
            return 2
    # Distinctiveness gate: the OLD changed-run must be ABSENT from the new-kc. If the fix
    # build itself still contains these bytes (location-independent), the sig is not unique to
    # the old version -- it is a common compiler idiom (e.g. a PAC autda/blraa vtable-call
    # sequence) or the "fix" never removed it. Either way its survival in later builds proves
    # nothing about an incomplete fix. Skip.
    try:
        if open(a.new_kc, "rb").read().count(sig) > 0:
            print("sym=%s: OLD changed-run sig (%dB) also present in new-kc -- not distinctive (common idiom / not removed by fix), skip" % (a.symbol, len(sig)), file=sys.stderr)
            return 2
    except Exception:
        pass
    print("sym=%s old_instrs=%d new_instrs=%d locindep_changed_run=%d instrs sig=%dB" % (
        a.symbol, len(o), len(n), len(cand), len(sig)))
    print("sig_hex=%s" % sig.hex())
    print("changed-run mnemonics: %s" % " | ".join(r[1] for r in cand[:8]) + (" ..." if len(cand) > 8 else ""))

    rows = []
    for bd in sorted(glob.glob(os.path.join(a.kernel_root, "*"))):
        if not os.path.isdir(bd):
            continue
        b = os.path.basename(bd)
        if b == "diff":
            continue
        # Default-open over BOTH cache layouts: <build>/<build>__MacOS/kernelcache.* and the
        # direct <build>/kernelcache.* layout (older point-release extractions). Skipping a
        # layout silently drops whole builds from the survival scan.
        for k in sorted(glob.glob(os.path.join(bd, b + "__MacOS", a.image_glob))
                        + glob.glob(os.path.join(bd, a.image_glob))):
            if k.endswith(".a2s"):
                continue
            try:
                c = open(k, "rb").read().count(sig)
            except Exception:
                continue
            if c > 0:
                rows.append((b, os.path.basename(k), c))
    print("builds carrying OLD sig:")
    seen = {}
    for b, img, c in rows:
        seen.setdefault(b, 0)
        seen[b] += 1
    for b in sorted(seen):
        print("  %s : %d image(s)" % (b, seen[b]))
    if not rows:
        print("  (none -- OLD byte sequence absent everywhere; fix removed it cleanly)")
    print("\nINTERPRET: builds NEWER than new-kc that still carry the OLD sig = incomplete-fix candidate.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

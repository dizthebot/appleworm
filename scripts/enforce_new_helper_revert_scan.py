#!/usr/bin/env python3
"""APPLEWORM new-helper / reverted-guard back-version scan (self_audit enforcer).

Closes a blind spot in scripts/kernel-func-diff.py: that producer feeds the incomplete-fix
byte-signature scanner only with COMMON functions ranked by size-delta (the "module grew"
channel), so a security fix that ADDS A NEW HELPER FUNCTION (e.g. a bounds/traversal check)
or a small surgical guard-add is invisible to it and to the byte-sig scanner. This scan finds
the complementary signal: a function that was ADDED in a same-major release (a fix) but is
GONE by the newest cached build of that same major -- a reverted/dropped security helper, a
distinct incomplete-fix shape. Pure nm text-symbol set algebra (cached), no disassembly, so it
is non-hunt-path and cheap. Verified instance (2026-12-22): _smb_symlink_target_is_unsafe
(smbfs SMB-server symlink-target traversal check) added in 25G332, absent from 25G342..26C5056a.

Best-effort: always exits 0, status via JSON. Imports build taxonomy + kc resolution from
enforce_incomplete_fix_scan (single source of truth)."""
import json
import os
import re
import subprocess
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)
import enforce_incomplete_fix_scan as ifs  # noqa: E402  (shared _build_tuple/_is_release/VK_ROOT/resolve_kc/latest_build_with_device/_env_int)

ROOT = ifs.ROOT
VK_ROOT = ifs.VK_ROOT
NM_CACHE = os.path.join(ROOT, "work", "nm-cache")
SEEN_PATH = os.path.join(ROOT, "data", "learning", "new_helper_revert_seen.json")

# Compiler-codegen symbol churn that renumbers/renames every build -- never a security helper.
_CODEGEN_RE = re.compile(
    r"^(__GLOBAL__|_GLOBAL__|___cxx|__cxx|_OUTLINED|__outlined|l_|ltmp|__block_|___block|___clang)"
)
_CODEGEN_SUFFIX_RE = re.compile(r"\.(cold|[0-9]+)(\.[0-9]+)?$")
# A reverted symbol whose name carries a safety-check token is a candidate dropped guard.
# Verb/noun shapes (anchored to avoid matching tokens inside idiom names), not a per-release list.
_SECURITY_NAME_RE = re.compile(
    r"_is_unsafe|_is_safe|_is_valid|_sanitiz|sanitize_|_validate|validate_|_check_|_canonical|"
    r"canonical_|_traversal|traversal_|_dotdot|_is_absolute|_is_permitted|_is_allowed|"
    r"_authoriz|bounds_check|_in_range|_within_|overflow_check|_reject|_is_within|path_is_",
    re.I,
)
# C++ ARC / generic-container / metaclass idioms that carry a security TOKEN (unsafeDelete,
# doNotOverride, ...) but are not security checks; and the spar/es template generics whose
# mangled names renumber a template constant (BitTrie<151> -> <155> -> <172>) every build and
# so appear "added then gone" without being a dropped guard. Excluded from candidates.
_IDIOM_EXCLUDE_RE = re.compile(
    r"unsafeDelete|doNotOverride|RefCounted|SharedPtr|UniquePtr|WeakPtr|ConcurrentHashMap|"
    r"BitTrie|RawRWLock|RWLockGuard|RawNopLock|SentinelA|MetaClass|_block_invoke|OSMetaClass|"
    r"TerminalNode|RetainRelease|ParkTokenVector|EndpointSecurity|EventManager|ProcessTracker|"
    r"N4spar|N2es|6PolicyEngine|PolicyEngine",
)


def _nm_text_syms(build, device):
    """Sorted unique text (t/T) symbol names for a build's kernelcache, cached under work/nm-cache."""
    kc = ifs.resolve_kc(build, device)
    if not kc or not os.path.exists(kc):
        return None
    os.makedirs(NM_CACHE, exist_ok=True)
    safe_dev = re.sub(r"[^A-Za-z0-9]", "_", device)
    cache = os.path.join(NM_CACHE, "%s__%s.syms" % (build, safe_dev))
    if os.path.exists(cache) and os.path.getsize(cache) > 0:
        try:
            with open(cache) as f:
                return set(f.read().split("\n")) - {""}
        except Exception:
            pass
    try:
        proc = subprocess.run(["nm", "-n", kc], capture_output=True, text=True, timeout=120)
    except Exception:
        return None
    syms = set()
    for ln in (proc.stdout or "").splitlines():
        p = ln.split()
        if len(p) >= 3 and p[1] in ("t", "T"):
            syms.add(p[2])
    try:
        with open(cache, "w") as f:
            f.write("\n".join(sorted(syms)))
    except Exception:
        pass
    return syms


def _devices():
    """All device strings present in the cache (default-open: derived, never a hardcoded list)."""
    devs = set()
    if not os.path.isdir(VK_ROOT):
        return []
    for b in os.listdir(VK_ROOT):
        bd = os.path.join(VK_ROOT, b)
        if not os.path.isdir(bd):
            continue
        import glob
        for pat in (os.path.join(bd, "kernelcache.release.*"),
                    os.path.join(bd, "*", "kernelcache.release.*")):
            for m in glob.glob(pat):
                if m.endswith(".a2s"):
                    continue
                dev = os.path.basename(m).split("kernelcache.release.", 1)[-1]
                if dev:
                    devs.add(dev)
    return sorted(devs)


def _release_pairs(device):
    """(old, fix, newest-same-major) for each consecutive same-major RELEASE pair of this device."""
    builds = []
    for b in os.listdir(VK_ROOT):
        if not os.path.isdir(os.path.join(VK_ROOT, b)):
            continue
        t = ifs._build_tuple(b)
        if not t or not ifs._is_release(b):
            continue
        kc = ifs.resolve_kc(b, device)
        if kc and os.path.exists(kc):
            builds.append(b)
    by_major = {}
    for b in builds:
        by_major.setdefault(ifs._build_tuple(b)[0], []).append(b)
    pairs = []
    for _maj, bs in sorted(by_major.items()):
        bs = sorted(bs, key=ifs._build_tuple)
        if len(bs) < 2:
            continue
        newest = bs[-1]
        for i in range(len(bs) - 1):
            pairs.append((bs[i], bs[i + 1], newest))
    return pairs


def _load_seen():
    try:
        with open(SEEN_PATH) as f:
            return set(json.load(f))
    except Exception:
        # pre-seed with the verified already-recorded instance so it is not re-surfaced
        return {"_smb_symlink_target_is_unsafe"}


def _save_seen(seen):
    try:
        os.makedirs(os.path.dirname(SEEN_PATH), exist_ok=True)
        with open(SEEN_PATH, "w") as f:
            json.dump(sorted(seen), f)
    except Exception:
        pass


def main():
    if not os.path.isdir(VK_ROOT):
        print(json.dumps({"status": "skip", "summary": "no variant-kernel cache"}))
        sys.exit(0)
    seen = _load_seen()
    pairs_scanned = 0
    reverted_nonchurn = 0
    candidates = []
    _cand_syms = set()
    try:
        for dev in _devices():
            pairs = _release_pairs(dev)
            if not pairs:
                continue
            nm_newest = {}
            for ob, fb, cb in pairs:
                so = _nm_text_syms(ob, dev)
                sf = _nm_text_syms(fb, dev)
                if cb not in nm_newest:
                    nm_newest[cb] = _nm_text_syms(cb, dev)
                sc = nm_newest[cb]
                if so is None or sf is None or sc is None:
                    continue
                pairs_scanned += 1
                added = sf - so
                added = {s for s in added if not _CODEGEN_RE.match(s) and not _CODEGEN_SUFFIX_RE.search(s)}
                reverted = added - sc
                reverted_nonchurn += len(reverted)
                for s in sorted(reverted):
                    if (_SECURITY_NAME_RE.search(s) and not _IDIOM_EXCLUDE_RE.search(s)
                            and s not in seen and s not in _cand_syms):
                        _cand_syms.add(s)  # one entry per unique dropped helper (dedup across devices)
                        candidates.append({"device": dev, "old": ob, "fix": fb,
                                           "newest": cb, "symbol": s})
    except Exception as e:  # best-effort
        print(json.dumps({"status": "error", "summary": "scan error: %s" % e,
                          "pairs_scanned": pairs_scanned}))
        sys.exit(0)

    if candidates:
        for c in candidates:
            seen.add(c["symbol"])
        _save_seen(seen)
        names = ", ".join(sorted({c["symbol"][:48] for c in candidates})[:5])
        summary = ("%d new reverted security-helper candidate(s) across %d same-major release "
                   "pairs: %s" % (len(candidates), pairs_scanned, names))
        print(json.dumps({"status": "candidate", "summary": summary,
                          "pairs_scanned": pairs_scanned,
                          "reverted_nonchurn": reverted_nonchurn, "candidates": candidates}))
        sys.exit(0)
    print(json.dumps({"status": "clean",
                      "summary": "new-helper-revert scan clean (%d pairs, %d non-churn reverts, "
                                 "none security-named/new)" % (pairs_scanned, reverted_nonchurn),
                      "pairs_scanned": pairs_scanned, "reverted_nonchurn": reverted_nonchurn}))
    sys.exit(0)


if __name__ == "__main__":
    main()

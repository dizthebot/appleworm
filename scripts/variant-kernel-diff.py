#!/usr/bin/env python3
"""Kernel variant-diff CONSUMER: turn staged kernelcaches into per-pair diff artifacts.

Root cause this closes (overseer source request 2026-08-31-kernel-diff-consumer.md):
`scripts/kernel-func-diff.py` existed, worked, and was documented in
`skills/kernel-groom-matrix/SKILL.md`, but NO producer ever ran it.
`scripts/variant-kernel-stage.sh` filled `work/variant-kernel/<build>/` with arch-valid
kernelcaches while `work/variant-kernel/diff/` never existed, and
`scripts/variant-artifact-guard.mjs` still reported ok=true because `kernel_ready_pairs`
only asserts that both caches are ON DISK -- never that a diff was computed. Net effect:
a green completeness guard over zero kernel analysis, and every `com.apple.kernel` CVE
row parked at needs-diff indefinitely.

Two derivations this script refuses to hardcode:

  1. Device pairing. Adjacent macOS builds do not agree on kernelcache file naming:
     25F84 ships `25F84__MacOS/kernelcache.release.VirtualMac2,1` (model identifiers,
     nested) while 25G72 ships flat `kernelcache.release.vma2` (board codenames). There
     is no alias table here. The same device is identified from INSIDE the image: each
     candidate's LC_FILESET_ENTRY id set is read with `otool -l`, and old/new candidates
     are paired by Jaccard overlap of those sets. Measured on 25F84->25G72 this recovers
     exact (1.0) matches for every device, including VirtualMac2,1 <-> vma2 and
     Mac16,5_6_7_8_9_11 <-> mac16j. The pair that is actually diffed is the matched pair
     covering the most fileset entries, so the artifact spans the widest kext set.

  2. Row attribution. A pair artifact is NOT evidence for every CVE row of that release.
     A row is marked `diffed` only when the artifact carries a signal for an image the
     row actually names: a non-empty export delta / bounds-check split for that exact
     fileset bundle id, or a ranked size-delta row for it. A pair whose XNU core shows
     `+0 -0` leaves `com.apple.kernel` rows at needs-diff, which is the honest state --
     silently flipping them would rebuild the same green-dashboard defect one layer up.

usage: variant-kernel-diff.py [--platform macos|ios|ipados] [--force] [--no-mark]
                              [--dry-run] [--limit N] [--json]
exit: 0 when every pair with both kernelcaches on disk produced an artifact, 1 when a pair
      whose inputs BOTH exist failed to diff (a real producer defect the autostage caller
      must surface), 2 on usage error. Absent inputs, --dry-run, and a held lock are
      reported in the JSON summary without failing the caller.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DIFFER = os.path.join(ROOT, "scripts", "kernel-func-diff.py")
MEM = os.path.join(ROOT, "bin", "appleworm-mem")
# A full kernel-diff scheduler pass over the manifest window is bounded well under
# this; a lock older than LOCK_MAX_AGE_SEC whose holder PID is no longer alive is an
# abandoned run (process killed between makedirs and the finally rmdir), not live
# contention. Without reclaim, one killed run wedges the lane at blocker=locked
# forever and every scheduled refresher invocation no-ops silently. (A Sep-24 manual
# run left exactly such a 175h stale lock.)
LOCK_MAX_AGE_SEC = int(os.environ.get("APPLEWORM_KERNEL_DIFF_LOCK_MAX_AGE_SEC", str(6 * 3600)))
KERNEL_NAME_RE = re.compile(r"^kernelcache\.release|\.kc$")
ENTRY_ID_RE = re.compile(r"^\s*entry_id\s+(\S+)", re.M)
GREW_ROW_RE = re.compile(r"^[+?]\d+\s+\d+->\d+\s+(\S+)\s")
EXPORT_DELTA_RE = re.compile(r"^# XNU-CORE EXPORT DELTA (\S+): old=\d+ new=\d+ \+(\d+) -(\d+)")
# Per-kext summary kernel-func-diff.py prints for EVERY kext (not just the
# monolithic com.apple.kernel bucket the env-var lines above feed). Captures
# the kext id and its semantic-change count so artifact_signals can record an
# explicit per-kext yes/no, stronger than the ranked_tokens name-token guess.
FUNC_DIFF_RE = re.compile(
    r"^# XNU-CORE FUNC-DIFF (\S+): anchors=\d+ changed=\d+ bti_noise=\d+ ambiguous=\d+ semantic=(\d+)")
SPLITS_RE = re.compile(r"^XNU_CORE_BOUNDS_CHECK_SPLITS=(\d+)")
CALLSEQ_RE = re.compile(r"^XNU_CORE_CALLSEQ_REGIONS_CHANGED=(\d+)")
# XNU-core body-growth and unexported-callee channels. An inline-guard patch (the
# CVE-2026-64700 class) adds no export and no resolvable callee, so REGIONS_CHANGED and the
# export delta are both 0 while the leaf body grows. These are the only channels that carry
# it, so kernel coverage must be derived from them too, not from CALLSEQ presence alone.
REGION_GREW_RE = re.compile(r"^XNU_CORE_REGION_GREW=(\d+)")
REGION_GREW_TIGHT_RE = re.compile(r"^XNU_CORE_REGION_GREW_TIGHT=(\d+)")
UNRESOLVED_DELTA_RE = re.compile(r"^XNU_CORE_UNRESOLVED_DELTA_REGIONS=(\d+)")
# Section-typed anchor + LC_FUNCTION_STARTS channel. `nm` types every com.apple.kernel
# fileset symbol `S`, so the main differ used to print `SKIPPED com.apple.kernel` and the
# XNU core reached the consumer with zero function rows -- CVE-2026-28982 and
# CVE-2026-65359 were both lost that way. This channel carries intra-function fixes that
# change no export and no resolvable callee, so kernel coverage must be OR-ed from it too.
FUNC_SEMANTIC_RE = re.compile(r"^XNU_CORE_FUNC_SEMANTIC=(\d+)")
FUNC_ANALYZED_RE = re.compile(r"^XNU_CORE_FUNC_ANALYZED=(\d+)")
# Codegen-contamination verdict from kernel-func-diff.py. A kernelcache pair that crosses an
# arm64e toolchain bump (beta -> GM) rewrites the MAJORITY of xnu functions with a uniform
# `+4 bti c` pad; the per-function candidate list is then dominated by that noise and cannot
# attribute a CVE to a leaf. Gating on this STRUCTURED token (never the comment prose) stops a
# contaminated pair from certifying com.apple.kernel CVE rows off unreliable bytes -- they must
# stay needs-diff until the same-toolchain last-shipping-GM -> new-GM pair is diffed.
CODEGEN_CONTAMINATED_RE = re.compile(r"^XNU_CORE_FUNC_CODEGEN_CONTAMINATED=(\d+)")
GUARD_SIGNAL_RE = re.compile(
    r"^XNU_CORE_GUARD_(?:CANDIDATES|CALLSEQ_BLIND|WRITE_CLASS|READ_CLASS|"
    r"WRITE_SHAPED|READ_SHAPED|SHRANK_CANDIDATES|SHRANK_CALLSEQ_BLIND)=(\d+)")
LIFETIME_SIGNAL_RE = re.compile(
    r"^XNU_CORE_LIFETIME_(?:CHANGE_REGIONS|FREE_DELTA_REGIONS)=(\d+)")
USERCOPY_RE = re.compile(r"^XNU_CORE_USERCOPY_ANCHORS=(\d+)")
# Symbol-free fileset analysis. Every shipped iOS/iPadOS kernelcache is stripped, so the
# symbol-name differ compares two EMPTY sets, exits EXIT_NO_TEXT_SYMBOLS, and the pair was
# recorded terminal `unsymbolized-kernelcache`. That verdict was a METHODOLOGY GAP, not an
# input property: an LC_FILESET_ENTRY kernelcache still carries a complete Mach-O per kext,
# and each kext's __TEXT_EXEC.__text extent is readable with no symbol table at all.
# Measured on ios 23F84__23G71 (26.5.2->26.6), 26 of 302 shared entries changed text size
# -- AppleAVE2 +18240, com.apple.kernel +10200, apfs +2836, IOGPUFamily +2000,
# security.sandbox +524 -- which is exactly the per-image attribution `image_covered`
# needs to mark a row. Section EXTENTS are used rather than content hashes because a
# fileset relinks every kext on each build, so raw bytes differ everywhere and discriminate
# nothing, while a text-size delta names the kexts whose code actually moved.
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035  # 0x35 | LC_REQ_DYLD
MH_MAGIC_64 = 0xFEEDFACF
FILESET_TEXT_SECTION = "__TEXT_EXEC.__text"
FILESET_DELTA_RE = re.compile(r"^# KERNEL FILESET DELTA (\S+): old=\d+ new=\d+ delta=[-+]\d+")
FILESET_TRAILER_RE = re.compile(r"^KERNEL_FILESET_ENTRY_DELTA=(\d+)", re.M)

# Structured symbolization coverage emitted by the differ. Absent on artifacts written
# before the trailer existed, which is why a cached artifact without it is recomputed
# rather than trusted: it cannot prove whether anything was analyzed.
SYMBOLIZED_RE = re.compile(r"^KERNEL_FUNC_DIFF_SYMBOLIZED=(\d+)", re.M)
DIFFER_IDENTITY_RE = re.compile(r"\bdiffer_sha256=([0-9a-f]{64})\b")
# Version stamps in a diff artifact header, used to reconstruct a pair whose builds have
# left the manifest adjacency window so an orphan recompute can still attribute CVE rows.
ARTIFACT_VERSIONS_RE = re.compile(r"\bold_version=(\S*)\s+new_version=(\S*)")
# `scripts/kernel-func-diff.py` exit status for "neither side carried any symbols".
EXIT_NO_TEXT_SYMBOLS = 3
# Typed blocker code for that state. It is an INPUT property (Apple ships iOS/iPadOS
# kernelcaches stripped), not a producer failure, so it is a soft blocker: the pair is
# terminal and re-running the differ can never change the outcome without an external
# symbolicator. Coverage accounting still reports it as zero analysis, never as done.
UNSYMBOLIZED_BLOCKER = "unsymbolized-kernelcache"
# Below this fileset-entry overlap the two candidates are different hardware, and a diff
# of them is kext-set noise rather than a build delta.
MIN_DEVICE_JACCARD = 0.90

# Emit every ranked row: the artifact is consumed by a program, so a human-sized top-N
# would silently drop the only signal some image has.
DIFF_TOP_N = "1000000"
PRODUCT_BY_PLATFORM = {"macos": "macOS", "ios": "iOS", "ipados": "iPadOS"}

# A pair is only a producer DEFECT when both kernelcaches are on disk and the differ still
# refused to emit an artifact. Absent inputs (older builds Apple no longer serves), an
# explicit --dry-run, and a concurrently held lock are expected states, not failures, so
# they must not make the autostage step report a warning on every scheduled pass.
SOFT_BLOCKERS = frozenset({"missing-input", "dry-run", "locked", UNSYMBOLIZED_BLOCKER})


def is_defect(blocker):
    """True when `blocker` names a producer failure rather than an expected skip."""
    if not blocker:
        return False
    return blocker.split(":", 1)[0].strip() not in SOFT_BLOCKERS


def kernel_root(platform):
    if platform == "macos":
        return os.environ.get("APPLEWORM_MACOS_KERNEL_ROOT", os.path.join(ROOT, "work", "variant-kernel"))
    env = {"ios": "APPLEWORM_IOS_KERNEL_ROOT", "ipados": "APPLEWORM_IPADOS_KERNEL_ROOT"}[platform]
    return os.environ.get(env, os.path.join(ROOT, "work", f"variant-kernel-{platform}"))


def manifest_targets(platform):
    path = os.path.join(ROOT, "data", "intel", f"{platform}_variant_targets.json")
    try:
        with open(path, "r") as fh:
            rows = json.load(fh)
    except (OSError, ValueError):
        return []
    return [r for r in rows if isinstance(r, dict) and r.get("build")]


def candidates(build_dir):
    out = []
    for dirpath, _dirnames, filenames in os.walk(build_dir):
        for name in filenames:
            if KERNEL_NAME_RE.search(name):
                out.append(os.path.join(dirpath, name))
    return sorted(out)


def fileset_entries(path):
    try:
        proc = subprocess.run(["otool", "-l", path], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return frozenset()
    return frozenset(ENTRY_ID_RE.findall(proc.stdout))


def _macho_section_sizes(buf, base):
    """{'__SEG.__sect': size} for the Mach-O at `base`, or None when `base` is not a Mach-O."""
    if base < 0 or base + 32 > len(buf):
        return None
    magic, _cpu, _sub, _ftype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<8I", buf, base)
    if magic != MH_MAGIC_64:
        return None
    out = {}
    off = base + 32
    for _ in range(ncmds):
        if off + 8 > len(buf):
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmdsize <= 0:
            break
        if cmd == LC_SEGMENT_64 and off + 72 <= len(buf):
            nsects = struct.unpack_from("<I", buf, off + 64)[0]
            sec = off + 72
            for _i in range(nsects):
                if sec + 80 > len(buf):
                    break
                sect = buf[sec:sec + 16].split(b"\0")[0].decode("ascii", "replace")
                seg = buf[sec + 16:sec + 32].split(b"\0")[0].decode("ascii", "replace")
                out[f"{seg}.{sect}"] = struct.unpack_from("<Q", buf, sec + 40)[0]
                sec += 80
        off += cmdsize
    return out


def fileset_text_extents(path):
    """{entry_id: __TEXT_EXEC.__text size} read straight from LC_FILESET_ENTRY sub-Mach-Os.

    Deliberately parses the load commands here instead of shelling out: the caller reaches
    this path precisely because the image has no symbol table, so every symbol-based tool
    returns nothing, and one file read answers the whole question.
    """
    try:
        with open(path, "rb") as fh:
            buf = fh.read()
    except OSError:
        return {}
    if len(buf) < 32:
        return {}
    magic, _cpu, _sub, _ftype, ncmds, _sizeofcmds, _flags, _res = struct.unpack_from("<8I", buf, 0)
    if magic != MH_MAGIC_64:
        return {}
    out = {}
    off = 32
    for _ in range(ncmds):
        if off + 8 > len(buf):
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, off)
        if cmdsize <= 0:
            break
        if cmd == LC_FILESET_ENTRY and off + 28 <= len(buf):
            fileoff = struct.unpack_from("<Q", buf, off + 16)[0]
            name_off = struct.unpack_from("<I", buf, off + 24)[0]
            entry_id = ""
            if 0 < name_off < cmdsize:
                entry_id = buf[off + name_off:off + cmdsize].split(b"\0")[0].decode("ascii", "replace")
            secs = _macho_section_sizes(buf, fileoff)
            if entry_id and secs and FILESET_TEXT_SECTION in secs:
                out[entry_id] = secs[FILESET_TEXT_SECTION]
        off += cmdsize
    return out


def fileset_delta_lines(old_kc, new_kc):
    """Symbol-free per-kext change attribution for a stripped pair.

    Returns (lines, changed). `changed` counts entries whose code section moved plus
    entries present on exactly one side; zero means the pair really is unanalyzable.
    """
    old = fileset_text_extents(old_kc)
    new = fileset_text_extents(new_kc)
    if not old or not new:
        return [], 0
    common = sorted(set(old) & set(new))
    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    moved = sorted(((new[e] - old[e], e) for e in common if new[e] != old[e]),
                   key=lambda row: (-abs(row[0]), row[1]))
    lines = [
        f"# KERNEL FILESET SECTION DELTA section={FILESET_TEXT_SECTION}"
        f" compared={len(common)} changed={len(moved)}"
        f" added={len(added)} removed={len(removed)}",
    ]
    for delta, entry in moved:
        lines.append(f"# KERNEL FILESET DELTA {entry}: old={old[entry]} new={new[entry]} delta={delta:+d}")
    for entry in added:
        lines.append(f"# KERNEL FILESET DELTA {entry}: old=0 new={new[entry]} delta={new[entry]:+d}")
    for entry in removed:
        lines.append(f"# KERNEL FILESET DELTA {entry}: old={old[entry]} new=0 delta={-old[entry]:+d}")
    changed = len(moved) + len(added) + len(removed)
    lines.append(
        f"KERNEL_FILESET_ENTRY_DELTA={changed} fileset_compared={len(common)}"
        f" fileset_added={len(added)} fileset_removed={len(removed)}"
    )
    return lines, changed


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def select_device_pair(old_dir, new_dir):
    """Pick same-device old/new kernelcaches by fileset-entry overlap.

    Returns (old_path, new_path, jaccard, common_entries) or (None, None, 0.0, 0).
    """
    old_sets = {p: fileset_entries(p) for p in candidates(old_dir)}
    new_sets = {p: fileset_entries(p) for p in candidates(new_dir)}
    best = (None, None, 0.0, 0)
    for old_path, old_set in sorted(old_sets.items()):
        if not old_set:
            continue
        for new_path, new_set in sorted(new_sets.items()):
            if not new_set:
                continue
            common = len(old_set & new_set)
            jaccard = common / len(old_set | new_set)
            if jaccard < MIN_DEVICE_JACCARD:
                continue
            # Widest coverage wins; jaccard then path break ties deterministically.
            if (common, jaccard) > (best[3], best[2]):
                best = (old_path, new_path, jaccard, common)
    return best


def artifact_signals(text):
    """Images the artifact carries a real signal for.

    Returns (delta_images, ranked_tokens): delta_images maps a full fileset bundle id to
    True when its export set moved or a bounds-check split was emitted; ranked_tokens
    holds the short image tokens kernel-func-diff.py prints on ranked size-delta rows
    (it prints `bundle.id.split('.')[-1]`, so callers match on the same last component).

    A stripped pair carries no export delta at all; its signal is the symbol-free
    `# KERNEL FILESET DELTA <bundle.id>` row, which names the exact fileset entry whose
    code section moved. Both bundle-id and last-component forms are recorded so a row
    matching either spelling of its target image is attributed.
    """
    delta_images = {}
    ranked_tokens = set()
    last_image = ""
    kernel_contaminated = False
    for line in text.splitlines():
        m = CODEGEN_CONTAMINATED_RE.match(line)
        if m:
            if int(m.group(1)) > 0:
                kernel_contaminated = True
            continue
        m = FILESET_DELTA_RE.match(line)
        if m:
            delta_images[m.group(1)] = True
            ranked_tokens.add(m.group(1).split(".")[-1])
            continue
        m = EXPORT_DELTA_RE.match(line)
        if m:
            last_image = m.group(1)
            delta_images[last_image] = (int(m.group(2)) + int(m.group(3))) > 0
            continue
        m = FUNC_DIFF_RE.match(line)
        if m:
            # Explicit per-kext signal: a real summary line said yes or no for
            # THIS kext specifically. image_covered must trust this over a bare
            # name-token match, in either direction.
            delta_images[m.group(1)] = int(m.group(2)) > 0
            continue
        m = SPLITS_RE.match(line)
        if m:
            if last_image and int(m.group(1)) > 0:
                delta_images[last_image] = True
            continue
        # Any of the three XNU-core channels may carry the delta; OR them and never let a
        # zero-count channel downgrade a delta another channel already proved. Marking the
        # kernel `True` on the mere PRESENCE of `XNU_CORE_CALLSEQ_REGIONS_CHANGED=` (the
        # prior behaviour) certified `...=0` artifacts as kernel coverage, which is how a
        # kernel CVE row reached `status=diffed` against an artifact whose only kernel
        # content was `SKIPPED com.apple.kernel`.
        m = (CALLSEQ_RE.match(line) or REGION_GREW_TIGHT_RE.match(line)
             or UNRESOLVED_DELTA_RE.match(line) or FUNC_SEMANTIC_RE.match(line)
             or GUARD_SIGNAL_RE.match(line) or LIFETIME_SIGNAL_RE.match(line)
             or USERCOPY_RE.match(line))
        if m:
            if int(m.group(1)) > 0:
                delta_images["com.apple.kernel"] = True
            else:
                delta_images.setdefault("com.apple.kernel", False)
            continue
        m = GREW_ROW_RE.match(line)
        if m:
            ranked_tokens.add(m.group(1))
    if kernel_contaminated:
        # The xnu candidate list for this pair is BTI-pad noise, not fix sites. Drop the
        # kernel signal from both channels (the export/body delta and the ranked "kernel"
        # token) so image_covered cannot attribute a com.apple.kernel CVE row to it. Other
        # images in the same artifact are untouched -- the contamination verdict is per-xnu.
        delta_images.pop("com.apple.kernel", None)
        ranked_tokens.discard("kernel")
    return delta_images, ranked_tokens


def record_xnu_core_counters(result, callseq_stdout):
    """Lift the XNU-core coverage counters out of the callseq stdout into the JSON result.

    Without these a caller cannot distinguish kernel-level coverage from export-only
    coverage without re-parsing the ranked rows of the artifact.
    """
    for line in callseq_stdout.splitlines():
        for regex, key in ((REGION_GREW_RE, "xnu_core_region_grew"),
                           (REGION_GREW_TIGHT_RE, "xnu_core_region_grew_tight"),
                           (UNRESOLVED_DELTA_RE, "xnu_core_unresolved_delta_regions"),
                           (FUNC_SEMANTIC_RE, "xnu_core_func_semantic"),
                           (FUNC_ANALYZED_RE, "xnu_core_func_analyzed"),
                           (GUARD_SIGNAL_RE, "xnu_core_guard_signal"),
                           (LIFETIME_SIGNAL_RE, "xnu_core_lifetime_signal"),
                           (USERCOPY_RE, "xnu_core_usercopy_anchors")):
            m = regex.match(line)
            if m:
                result[key] = int(m.group(1))
                break
    return result


def image_covered(target_image, delta_images, ranked_tokens):
    if target_image in delta_images:
        # An explicit per-image signal exists (FILESET_DELTA_RE, EXPORT_DELTA_RE,
        # SPLITS_RE, or the per-kext FUNC_DIFF_RE summary all set this). Trust it
        # over the ranked_tokens name-token guess in EITHER direction: a False
        # here means the artifact itself already checked this exact image and
        # found no change, which must not be overridden by an unrelated ranked
        # row elsewhere in the same pair whose short name happens to collide
        # (e.g. a Sandbox-row false-positive from an AppleAVD-centric pair whose
        # own per-kext summary for Sandbox already read changed=0/semantic=0).
        return bool(delta_images[target_image])
    # No image ever explicitly checked this target: fall back to the weaker
    # ranked-token heuristic, which remains the only signal for a pair that
    # never printed a per-image summary for it at all.
    return target_image.split(".")[-1] in ranked_tokens


def _version_tuple(version):
    parts = []
    for piece in str(version).strip().split("."):
        if not piece.isdigit():
            return None
        parts.append(int(piece))
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)


def pair_old_precedes_fix(row_version, old_version):
    """True when the pair's OLD build is strictly before the release the row was fixed in.

    version_series_match only checks the NEW side, so a row fixed in 26.6 was attributed to the
    26.6.1 -> 26.6.2 pair: both builds are post-fix, the patch cannot be in that diff, and the
    row sat diffed on wrong-pair evidence (CVE-2026-28982). The old version must sort before the
    row's fixed version ("27" is 27.0.0, "26.6" is 26.6.0). An unparseable or missing old version
    is not bracketed (fail closed: the row stays needs-diff).
    """
    rv = _version_tuple(row_version)
    ov = _version_tuple(old_version)
    if rv is None or ov is None:
        return False
    return ov < rv


def version_series_match(row_version, pair_version):
    """True when a CVE row versioned `row_version` is bracketed by a diff pair whose
    FIXED build is `pair_version`.

    The Apple CVE matrix labels a macOS/iOS cohort by the MAJOR train it was fixed in
    (e.g. `version="27"`, 178 needs-diff rows), while the kernel-stage manifest labels
    every build with its dotted point release (`"27.0"`, `"27.0.1"`). An exact string
    compare (`"27" != "27.0"`) silently skipped the ENTIRE macOS-27 cohort, so the
    kernel variant lane produced the `26A5425a__26A428` artifact yet attributed zero
    rows and the top-queue CVEs sat at needs-diff forever.

    A shorter dotted row version is admitted to any pair whose fixed build lies in that
    train (`"27"` -> `"27.0"`, `"27.0.1"`). Admitting the whole train cannot
    false-attribute: `image_covered` still gates on the pair's real per-image delta, so
    a pair that does not actually change the row's target image marks nothing. The
    reverse direction (a MORE specific row than the pair's fixed build, e.g. a `"27.0.1"`
    row against a `"27.0"` pair) is deliberately NOT matched, since a later point
    release's fix is not bracketed by an earlier build.
    """
    rv = str(row_version).strip()
    pv = str(pair_version).strip()
    if not rv or not pv:
        return False
    return rv == pv or pv.startswith(rv + ".")


def needs_diff_rows(product):
    if not os.access(MEM, os.X_OK):
        return []
    try:
        proc = subprocess.run(
            [MEM, "apple-cves", "matrix", "-json", "-product", product,
             "-status", "needs-diff", "-n", "100000"],
            capture_output=True, text=True, timeout=180, cwd=ROOT)
        rows = json.loads(proc.stdout or "[]")
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    return rows if isinstance(rows, list) else []


def mark_row(lead_key, evidence, dry_run):
    if dry_run:
        return True, "dry-run"
    try:
        proc = subprocess.run(
            [MEM, "apple-cves", "mark", "-lead", lead_key, "-status", "diffed",
             "-evidence", evidence],
            capture_output=True, text=True, timeout=120, cwd=ROOT)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout or "").strip()[:200]
    return True, ""


def source_rev():
    try:
        proc = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True,
                              timeout=30, cwd=ROOT)
        return proc.stdout.strip() or "UNKNOWN"
    except (OSError, subprocess.SubprocessError):
        return "UNKNOWN"


# The differ sources whose content decides WHAT an artifact can report. `source_rev` is the
# repo HEAD, which advances on every unrelated commit and so can never answer "was this
# artifact produced by the current analyzer?". These two files can.
DIFFER_SOURCES = ("scripts/kernel-func-diff.py", "scripts/variant-kernel-diff.py")


def differ_identity():
    """Content identity of the analyzer, mirrored byte-for-byte by appleCVEKernelDifferIdentity.

    Format: sha256 over `<relpath>\n<sha256(file)>\n` per source, sorted by relpath.

    An artifact is a claim produced BY an analyzer. When the analyzer gains a channel the
    old one could not emit, every certification it minted becomes a claim about a question
    that was never asked. The XNU-core region-growth channel is the worked example: 31 CVE
    rows stayed `status=diffed` against artifacts written by a differ that could not size
    XNU-core bodies, so the CVSS-9.8 Kernel UAF cluster read as covered while no candidate
    of its class had ever been proposed. Stamping the analyzer identity makes that
    machine-checkable instead of requiring someone to remember.
    """
    h = hashlib.sha256()
    for rel in sorted(DIFFER_SOURCES):
        try:
            with open(os.path.join(ROOT, rel), "rb") as fh:
                digest = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            return "UNKNOWN"
        h.update(f"{rel}\n{digest}\n".encode())
    return h.hexdigest()


def artifact_differ_current(text):
    """Whether a cached artifact was produced by the current analyzer bytes.

    UNKNOWN fails open to avoid a recompute storm when the producer sources cannot be read;
    the consumer independently refuses certification in that state.
    """
    current = differ_identity()
    if current == "UNKNOWN":
        return True
    match = DIFFER_IDENTITY_RE.search(text)
    return bool(match and match.group(1) == current)


def artifact_symbolized(text):
    """True/False from the differ's symbolization trailer, None when the artifact predates it."""
    m = SYMBOLIZED_RE.search(text)
    if not m:
        return None
    return m.group(1) != "0"


def artifact_fileset_analyzed(text):
    """True/False from the fileset trailer, None when the artifact predates it.

    None is the important state: the eight iOS/iPadOS artifacts written before the
    symbol-free fallback existed carry `KERNEL_FUNC_DIFF_SYMBOLIZED=0` and nothing else,
    and must be RECOMPUTED rather than trusted as a terminal verdict.
    """
    m = FILESET_TRAILER_RE.search(text)
    if not m:
        return None
    return int(m.group(1)) > 0


def orphan_pair_from_artifact(platform, diff_dir, fname):
    """Reconstruct (older, newer) target dicts for a diff artifact whose builds have left
    the manifest adjacency window.

    Staleness must be a property of the ARTIFACT on disk, not of the current manifest
    window: once the manifest rolls forward to a new train the previous-train GM leaves the
    adjacency loop, so the cross-train fix-boundary pair (previous-train GM -> first build of
    the new train) is never re-enumerated and its pre-fix artifact keeps certifying CVE rows
    off obsolete-differ bytes. Returns None when the filename is not a pair artifact or when
    either build's staged kernelcache tree is absent (nothing to recompute from).
    """
    if not fname.endswith(".txt"):
        return None
    stem = fname[:-4]
    old_build, sep, new_build = stem.partition("__")
    if not sep or not old_build or not new_build:
        return None
    root_dir = kernel_root(platform)
    if not os.path.isdir(os.path.join(root_dir, old_build)):
        return None
    if not os.path.isdir(os.path.join(root_dir, new_build)):
        return None
    old_ver = new_ver = ""
    try:
        with open(os.path.join(diff_dir, fname), "r") as fh:
            head = fh.read(8192)
        m = ARTIFACT_VERSIONS_RE.search(head)
        if m:
            old_ver, new_ver = m.group(1), m.group(2)
    except OSError:
        pass
    if not new_ver or not old_ver:
        # Fall back to the manifest by build so mark_pair_rows can still attribute rows for
        # the side that is still in the manifest (typically the new build).
        by_build = {t.get("build", ""): t for t in manifest_targets(platform)}
        new_ver = new_ver or str(by_build.get(new_build, {}).get("version", ""))
        old_ver = old_ver or str(by_build.get(old_build, {}).get("version", ""))
    return ({"build": old_build, "version": old_ver},
            {"build": new_build, "version": new_ver})


def sweep_orphan_artifacts(platform, diff_dir, enumerated, args, rev):
    """Lazily recompute every stale orphan diff artifact not covered by the adjacency loop.

    Yields run_pair results. An orphan is only recomputed when its differ identity is stale
    (a fresh artifact is left untouched) and both build trees are present; this is what stops
    a pair that left enumeration from certifying rows off obsolete-differ bytes. The generator
    is lazy so the caller's --limit break stops it before the next (expensive) recompute.
    """
    if not os.path.isdir(diff_dir):
        return
    for fname in sorted(os.listdir(diff_dir)):
        if not fname.endswith(".txt"):
            continue
        stem = fname[:-4]
        if stem in enumerated:
            continue
        try:
            with open(os.path.join(diff_dir, fname), "r") as fh:
                head = fh.read(8192)
        except OSError:
            continue
        if not head or artifact_differ_current(head):
            continue
        pair = orphan_pair_from_artifact(platform, diff_dir, fname)
        if not pair:
            continue
        older, newer = pair
        result = run_pair(platform, older, newer, diff_dir, args, rev)
        result["orphan_sweep"] = True
        yield result


def header_lines(platform, pair_key, result, old_kc, new_kc, jaccard, common, rev, exit_code, started):
    return [
        "# appleworm-kernel-variant-diff",
        f"# platform={platform} pair={pair_key}"
        f" old_version={result['old_version']} new_version={result['new_version']}",
        f"# old_kernelcache={os.path.relpath(old_kc, ROOT)} sha256={sha256(old_kc)}",
        f"# new_kernelcache={os.path.relpath(new_kc, ROOT)} sha256={sha256(new_kc)}",
        f"# device_match=jaccard={jaccard:.4f} common_fileset_entries={common}",
        f"# source_rev={rev} differ_sha256={differ_identity()} differ_exit={exit_code}"
        f" generated_at={time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}"
        f" elapsed_sec={time.time() - started:.1f}",
    ]


def write_artifact(out_path, header, body):
    tmp_path = f"{out_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w") as fh:
        fh.write("\n".join(header) + "\n" + body)
    os.replace(tmp_path, out_path)


def run_pair(platform, older, newer, diff_dir, args, rev):
    pair_key = f"{older['build']}__{newer['build']}"
    result = {
        "pair": pair_key,
        "old_build": older["build"],
        "new_build": newer["build"],
        "old_version": older.get("version", ""),
        "new_version": newer.get("version", ""),
        "artifact": "",
        "diffed": False,
        "blocker": "",
        "marked": [],
        "mark_errors": [],
        # Kernel-level coverage counters, so a consumer can tell an artifact that actually
        # compared XNU-core bodies from one that only diffed the export set.
        "xnu_core_region_grew": 0,
        "xnu_core_region_grew_tight": 0,
        "xnu_core_unresolved_delta_regions": 0,
    }
    out_path = os.path.join(diff_dir, f"{pair_key}.txt")
    rel_out = os.path.relpath(out_path, ROOT)
    root_dir = kernel_root(platform)
    old_dir = os.path.join(root_dir, older["build"])
    new_dir = os.path.join(root_dir, newer["build"])
    if not os.path.isdir(old_dir) or not os.path.isdir(new_dir):
        result["blocker"] = "missing-input"
        return result

    cached_text = ""
    cached_symbolized = None
    cached_fileset = None
    if os.path.exists(out_path) and not args.force:
        try:
            with open(out_path, "r") as fh:
                cached_text = fh.read()
        except OSError:
            cached_text = ""
        if cached_text:
            cached_symbolized = artifact_symbolized(cached_text)
            cached_fileset = artifact_fileset_analyzed(cached_text)
    cached_differ_current = artifact_differ_current(cached_text) if cached_text else False
    if (cached_symbolized is True or cached_fileset is True) and cached_differ_current:
        result["artifact"] = rel_out
        result["diffed"] = True
    elif cached_symbolized is False and cached_fileset is False:
        # Terminal only when BOTH routes were probed and both came back empty: no symbol
        # table AND no fileset entry whose code section changed size. A stripped image is
        # not by itself terminal -- that premise cost this lane every iOS/iPadOS pair.
        result["artifact"] = rel_out
        result["blocker"] = (f"{UNSYMBOLIZED_BLOCKER}: cached artifact reports"
                             f" KERNEL_FUNC_DIFF_SYMBOLIZED=0 and no fileset entry changed size")
        return result
    else:
        # Missing, forced, or written before the symbolization/fileset trailers existed. A
        # pre-trailer artifact is NOT evidence of coverage, so it is recomputed. This is the
        # state every existing iOS/iPadOS artifact is in: SYMBOLIZED=0 with no fileset probe.
        old_kc, new_kc, jaccard, common = select_device_pair(old_dir, new_dir)
        if not old_kc or not new_kc:
            result["blocker"] = "device-mismatch"
            return result
        if args.dry_run:
            result["blocker"] = "dry-run"
            result["artifact"] = rel_out
            return result
        started = time.time()
        try:
            proc = subprocess.run([sys.executable, DIFFER, old_kc, new_kc, DIFF_TOP_N],
                                  capture_output=True, text=True, timeout=1800, cwd=ROOT)
        except (OSError, subprocess.SubprocessError) as exc:
            result["blocker"] = f"differ-failed: {exc}"
            return result
        if not proc.stdout.strip():
            result["blocker"] = f"differ-empty: {(proc.stderr or '').strip()[:200]}"
            return result
        if proc.returncode == EXIT_NO_TEXT_SYMBOLS:
            # No symbol table: the name-keyed differ and the call-sequence pass are both
            # vacuous. The FILESET structure is not -- a kernelcache carries one embedded
            # Mach-O per kext under LC_FILESET_ENTRY, so per-kext code-size deltas are
            # readable straight from the load commands with no symbols at all. Fall back to
            # that instead of declaring the pair terminal.
            fileset_lines, fileset_changed = fileset_delta_lines(old_kc, new_kc)
            body = proc.stdout
            if fileset_lines:
                body = body.rstrip("\n") + "\n" + "\n".join(fileset_lines) + "\n"
            write_artifact(out_path, header_lines(platform, pair_key, result, old_kc, new_kc,
                                                  jaccard, common, rev, proc.returncode, started),
                           body)
            result["artifact"] = rel_out
            if fileset_changed <= 0:
                result["blocker"] = (f"{UNSYMBOLIZED_BLOCKER}: {os.path.basename(old_kc)} carries no"
                                     f" symbol table and no fileset entry changed code size")
                return result
            result["diffed"] = True
            return mark_pair_rows(platform, args, result, out_path, rel_out)
        try:
            callseq = subprocess.run(
                [sys.executable, DIFFER, "--xnu-callseq", old_kc, new_kc],
                capture_output=True, text=True, timeout=1800, cwd=ROOT)
        except (OSError, subprocess.SubprocessError) as exc:
            result["blocker"] = f"xnu-callseq-failed: {exc}"
            return result
        if callseq.returncode == EXIT_NO_TEXT_SYMBOLS:
            result["artifact"] = rel_out
            result["blocker"] = (f"{UNSYMBOLIZED_BLOCKER}: XNU core carries no call-sequence"
                                 f" anchors on one side of the pair")
            return result
        if callseq.returncode != 0 or not callseq.stdout.strip():
            detail = (callseq.stderr or callseq.stdout or "empty output").strip()[:200]
            result["blocker"] = f"xnu-callseq-failed: {detail}"
            return result
        record_xnu_core_counters(result, callseq.stdout)
        write_artifact(out_path, header_lines(platform, pair_key, result, old_kc, new_kc,
                                              jaccard, common, rev, proc.returncode, started),
                       proc.stdout + callseq.stdout)
        result["artifact"] = rel_out
        result["diffed"] = True

    return mark_pair_rows(platform, args, result, out_path, rel_out)


def mark_pair_rows(platform, args, result, out_path, rel_out):
    """Attribute a written diff artifact to the needs-diff CVE rows it covers.

    Shared by both producing routes -- the symbolized ranked diff and the symbol-free
    fileset delta -- so a stripped pair marks rows through exactly the same evidence
    path as a symbolized one, and neither route can drift from the other.
    """
    if args.no_mark or args.dry_run or not result["diffed"]:
        return result
    product = PRODUCT_BY_PLATFORM.get(platform, "")
    if not product or not result["new_version"]:
        return result
    with open(out_path, "r") as fh:
        delta_images, ranked_tokens = artifact_signals(fh.read())
    for row in needs_diff_rows(product):
        if not version_series_match(row.get("version", ""), result["new_version"]):
            continue
        if not pair_old_precedes_fix(row.get("version", ""), result.get("old_version", "")):
            continue
        lead_key = str(row.get("lead_key", "")).strip()
        if not lead_key:
            continue
        images = row.get("target_images") or []
        if not isinstance(images, list):
            continue
        hit = next((i for i in images if image_covered(str(i), delta_images, ranked_tokens)), "")
        if not hit:
            continue
        ok, err = mark_row(lead_key, f"{rel_out} (image={hit})", args.dry_run)
        if ok:
            result["marked"].append(lead_key)
        else:
            result["mark_errors"].append(f"{lead_key}: {err}")
    return result


def _holder_alive(lock_dir):
    """Return (pid, alive) for the lock's recorded holder.

    pid is None when no holder file exists (lock dir created but the writer died
    before recording identity). alive is True only when a live process owns the pid;
    PermissionError means the pid exists under another uid, which still counts alive.
    """
    holder = os.path.join(lock_dir, "holder")
    try:
        with open(holder, "r") as fh:
            pid = int(fh.readline().strip())
    except (OSError, ValueError):
        return None, False
    if pid <= 0:
        return pid, False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return pid, False
    except PermissionError:
        return pid, True
    except OSError:
        return pid, False
    return pid, True


def _lock_stale_reason(lock_dir):
    """Return a reason string when the existing lock is abandoned, else None.

    Stale when the holder pid is not alive OR the lock predates LOCK_MAX_AGE_SEC.
    A live holder inside the age window is respected (returns None). PID reuse is
    bounded by the age test: a reused-but-unrelated pid is reclaimed once the lock
    ages past the window, so the worst case is a single bounded wait, never a wedge.
    """
    pid, alive = _holder_alive(lock_dir)
    if not alive:
        return f"holder-dead pid={pid}"
    try:
        age = time.time() - os.path.getmtime(lock_dir)
    except OSError:
        return "mtime-unreadable"
    if age > LOCK_MAX_AGE_SEC:
        return f"age={int(age)}s>max={LOCK_MAX_AGE_SEC}s pid={pid}"
    return None


def _write_holder(lock_dir):
    try:
        with open(os.path.join(lock_dir, "holder"), "w") as fh:
            fh.write(f"{os.getpid()}\n{int(time.time())}\n")
    except OSError:
        pass


def _release_lock(lock_dir):
    try:
        os.remove(os.path.join(lock_dir, "holder"))
    except OSError:
        pass
    try:
        os.rmdir(lock_dir)
    except OSError:
        pass


def acquire_lock(lock_dir, summary):
    """Acquire the scheduler lock, reclaiming an abandoned (stale) lock in place.

    Returns True on acquisition. On live contention sets summary['blocker']='locked'
    and returns False. Records summary['reclaimed_stale_lock'] with the reason when a
    stale lock was reclaimed so the refresher log and metrics can see the self-heal.
    """
    try:
        os.makedirs(lock_dir)
        _write_holder(lock_dir)
        return True
    except FileExistsError:
        pass
    reason = _lock_stale_reason(lock_dir)
    if reason is None:
        summary["blocker"] = "locked"
        return False
    # Abandoned lock: reclaim it. Remove the holder file then the dir, recreate.
    _release_lock(lock_dir)
    try:
        os.makedirs(lock_dir)
    except FileExistsError:
        # Lost a race to another reclaimer/acquirer; treat as live contention.
        summary["blocker"] = "locked"
        return False
    _write_holder(lock_dir)
    summary["reclaimed_stale_lock"] = reason
    return True


def main():
    parser = argparse.ArgumentParser(add_help=True)
    parser.add_argument("--platform", default="macos", choices=sorted(PRODUCT_BY_PLATFORM))
    parser.add_argument("--force", action="store_true", help="recompute diffs that already exist")
    parser.add_argument("--no-mark", action="store_true", help="write artifacts only, never touch CVE rows")
    parser.add_argument("--dry-run", action="store_true", help="report planned work, mutate nothing")
    parser.add_argument("--limit", type=int, default=0, help="stop after N pairs (0 = all)")
    parser.add_argument("--json", action="store_true", help="emit only the JSON summary")
    args = parser.parse_args()

    platform = args.platform
    targets = manifest_targets(platform)
    diff_dir = os.path.join(kernel_root(platform), "diff")
    lock_dir = os.path.join(ROOT, "work", f"{platform}-kernel-diff.lock")
    summary = {
        "platform": platform,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "expected_pairs": max(0, len(targets) - 1),
        "diffed_pairs": 0,
        "marked_rows": 0,
        "failed_pairs": [],
        "pairs": [],
    }
    if not targets:
        summary["blocker"] = "missing-manifest"
        print(json.dumps(summary))
        return 0
    if not acquire_lock(lock_dir, summary):
        print(json.dumps(summary))
        return 0
    try:
        if not args.dry_run:
            os.makedirs(diff_dir, exist_ok=True)
        rev = source_rev()
        done = 0
        # Manifest is newest-first; pair each release with the one it shipped after.
        for i in range(len(targets) - 1):
            if args.limit and done >= args.limit:
                break
            result = run_pair(platform, targets[i + 1], targets[i], diff_dir, args, rev)
            summary["pairs"].append(result)
            if result["diffed"]:
                summary["diffed_pairs"] += 1
            elif is_defect(result["blocker"]):
                summary["failed_pairs"].append(result["pair"])
            summary["marked_rows"] += len(result["marked"])
            done += 1
            if not args.json:
                print(f"[{platform}] {result['pair']} diffed={result['diffed']}"
                      f" marked={len(result['marked'])} blocker={result['blocker'] or 'none'}",
                      file=sys.stderr)
        # Staleness is a property of the ARTIFACT on disk, not of the manifest window: a pair
        # that left enumeration (e.g. the previous-train GM once the manifest advances to a new
        # train) must not keep certifying CVE rows off obsolete-differ bytes. Recompute every
        # stale orphan artifact so the cross-train fix-boundary pair is never silently dropped.
        enumerated = {f"{targets[i + 1]['build']}__{targets[i]['build']}"
                      for i in range(len(targets) - 1)}
        if not (args.limit and done >= args.limit):
            for result in sweep_orphan_artifacts(platform, diff_dir, enumerated, args, rev):
                summary["pairs"].append(result)
                if result["diffed"]:
                    summary["diffed_pairs"] += 1
                elif is_defect(result["blocker"]):
                    summary["failed_pairs"].append(result["pair"])
                summary["marked_rows"] += len(result["marked"])
                summary["orphan_pairs"] = summary.get("orphan_pairs", 0) + 1
                done += 1
                if not args.json:
                    print(f"[{platform}] orphan {result['pair']} diffed={result['diffed']}"
                          f" marked={len(result['marked'])} blocker={result['blocker'] or 'none'}",
                          file=sys.stderr)
                if args.limit and done >= args.limit:
                    break
    finally:
        _release_lock(lock_dir)
    print(json.dumps(summary))
    return 1 if summary["failed_pairs"] else 0


if __name__ == "__main__":
    sys.exit(main())

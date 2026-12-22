#!/usr/bin/env python3
# Address-bearing kernel function-diff. `ipsw kernel syms` is not a real subcommand and
# the name-only diff (_changed_funcs.txt) collapses to ~7600 noisy symbols, so it cannot
# pinpoint a CVE leaf. This instead runs `nm -n` on both kernelcaches (fileset Mach-O,
# already decompressed), estimates each function's SIZE from the distance to the next
# TEXT symbol in its fileset entry, and ranks functions that CHANGED size old->new. A
# function that GREW is a "patch added a bounds check / guard" candidate — the security
# fix. Narrow the top results by the CVE's impact ("write kernel memory" -> a store/copy
# leaf) to isolate the leaf, then hunt its unpatched sibling on the current build.
#
# The size model is a PROXY, and the two ways it lies are handled explicitly rather than
# printed as findings:
#
#   1. Symbol type. `nm` emits data/cstring/export-stub symbols interleaved with code.
#      Sizing those, or letting them terminate a real function, invents growth out of
#      section padding. `nm` reports `com.apple.kernel` fileset symbols as `S`, so sizing
#      them produced fabricated 90-190 KB "functions" (`_nfs_unregister_hooks` 163024,
#      `_sysctl__vfs_generic_children` 109816) whose deltas track padding, not code. Only
#      `t`/`T` symbols are sized or used as boundaries in the nm lane.
#
#      The `S` letter is an nm FILESET-HANDLING defect, NOT proof that those symbols are
#      export stubs, and the previous claim here ("ONLY `S` export stubs and no local text
#      symbols at all") is FALSIFIED. Measured on 26A428/mac14j: `nm -n` types all 6947
#      com.apple.kernel symbols `S`/`D`, while `ipsw macho info -t com.apple.kernel -n`
#      reports 6115 of them in `(__TEXT_EXEC,__text)` and disassembling one lands on a real
#      `pacibsp` prologue. Typing a symbol by its SECTION rather than by the nm letter
#      recovers the whole XNU core as code anchors -- see `macho_code_anchors`.
#
#      SKIPPED alone is a coverage hole, not a result: for `com.apple.kernel` it means the
#      entire XNU core -- the highest-payout component in the advisory -- yields zero rows,
#      and a caller reading only the ranked output cannot tell. Every skipped fileset now
#      gets an XNU-CORE EXPORT DELTA section instead, diffing the KPI export set that a
#      stripped fileset still carries, out of the SAME `nm -n` pass. A newly exported
#      accessor beside an explicit `*_unchecked` sibling is the signature of a validity
#      check added with an internal bypass (measured 25F84->25G72: 6873->6875 exports, zero
#      removals, `+_upl_phys_page` `+_upl_phys_page_unchecked`, versus 406 rows of kext
#      noise). The machine-readable trailer XNU_CORE_UNANALYZED=<0|1> plus a non-zero exit
#      status reports a skipped fileset that could not even be export-diffed, so silence is
#      detectable by a caller rather than being a `#` comment.
#
#   2. Successor identity. extent(f) = addr(next) - addr(f) only measures f's body when
#      `next` is the SAME symbol in both builds. An inserted adjacent function, or an
#      alias appearing/disappearing, changes the span without changing f, which is how
#      unchanged functions were ranked as growth. Rows whose successor symbol differs
#      across the pair are separated into a LAYOUT-AMBIGUOUS section rather than dropped,
#      so a real patch that also added a neighbouring helper is still visible.
#
# Aliases (several names at one address) share one extent instead of the previous
# arbitrary last-name-wins, so a name cannot gain or lose a size because alias sort order
# moved between builds.
#
# LC_FUNCTION_STARTS is NOT absent from kernelcaches; the earlier note here ("verified:
# 0 load commands on 25G72/vma2") read the OUTER fileset header, not the per-entry one.
# Measured: `ipsw macho info -t com.apple.kernel -l` shows `028: LC_FUNCTION_STARTS` on
# both 25G72 and 26A428, yielding 22951 (26A5425a) / 22954 (26A428) EXACT function extents
# with no symbols required. The XNU-core lane uses them (`macho_function_starts`); the nm
# lane still uses the successor check because per-kext fileset entries are diffed through
# nm output that carries no load commands.
#
# usage: kernel-func-diff.py <old_kernelcache> <new_kernelcache> [top_n] [name_filter_regex]
# exit: 0 = every nm-skipped fileset was covered by the function channel or export-diffed;
#       2 = XNU_CORE_UNANALYZED=1; 3 = neither side carried any symbols
import sys, subprocess, re, collections, bisect, difflib, struct, mmap


_IFS_LEAVES = []


def _ifs_emit_leaf(symbol, kext, delta=0):
    """APPLEWORM: collect one changed kernel leaf (|delta|, symbol, full kext) for the incomplete-fix
    scanner feed. _ifs_flush() ranks by |delta| and writes the top N at exit. Best-effort; the
    collect step cannot affect diff output."""
    try:
        if symbol and symbol.startswith("_") and kext:
            _IFS_LEAVES.append((abs(int(delta or 0)), symbol, kext))
    except Exception:
        pass


def _ifs_flush():
    """APPLEWORM: write the top-|delta| collected leaves to data/learning/patched_function_leaves.jsonl
    (registered via atexit so it runs on every sys.exit path). Ranking by delta keeps the real fix (a
    guard addition grows the function) ahead of small codegen/boilerplate churn, so the cap never drops
    the security leaf for a constructor. Size-guarded; all errors swallowed."""
    try:
        import os as _o, json as _j
        if not _IFS_LEAVES:
            return
        path = _o.path.join("data", "learning", "patched_function_leaves.jsonl")
        try:
            if _o.stat(path).st_size >= (5 << 20):
                return
        except OSError:
            pass
        m1 = re.search(r"variant-kernel/([^/]+)/", sys.argv[1] if len(sys.argv) > 1 else "")
        m2 = re.search(r"variant-kernel/([^/]+)/", sys.argv[2] if len(sys.argv) > 2 else "")
        ob = m1.group(1) if m1 else ""
        nb = m2.group(1) if m2 else ""
        if not (ob and nb and ob != nb):
            return
        d1 = re.search(r"kernelcache\.release\.([^/\s]+)", sys.argv[1] if len(sys.argv) > 1 else "")
        d2 = re.search(r"kernelcache\.release\.([^/\s]+)", sys.argv[2] if len(sys.argv) > 2 else "")
        dev = d1.group(1) if d1 else ""
        if not dev or not d2 or d2.group(1) != dev:
            return  # cross-device or unknown-device diff is invalid; emit nothing
        cap = int(float(_o.environ.get("APPLEWORM_INCOMPLETE_FIX_LEAF_CAP", "30")))
        seen, ranked = set(), []
        for d, sym, kx in sorted(_IFS_LEAVES, key=lambda x: -x[0]):
            if (sym, kx) in seen:
                continue
            seen.add((sym, kx))
            ranked.append((d, sym, kx))
            if len(ranked) >= cap:
                break
        _o.makedirs(_o.path.dirname(path), exist_ok=True)
        with open(path, "a") as f:
            for d, sym, kx in ranked:
                f.write(_j.dumps({"symbol": sym, "entry": kx, "old_build": ob,
                                  "new_build": nb, "device": dev, "delta": d,
                                  "src": "kernel-func-diff"}) + "\n")
    except Exception:
        pass


import atexit as _ifs_atexit
_ifs_atexit.register(_ifs_flush)


MAX_FUNC_SIZE = 0x40000          # sane function body size
TEXT_TYPES = frozenset("tT")     # nm: local/external text symbol == code
MAX_FAMILY = 12                  # sibling exports printed as context for an added symbol
# XNU-core region growth. Anchor extents in __TEXT_EXEC approximate a body only in the
# anchor-dense band; above this the extent spans unexported helpers and measures the gap.
XNU_TIGHT_BAND = 1024            # old extent below which a region growth reads as one body
XNU_GROWTH_TOPN = 25             # ranked XNU-core growth rows printed per channel
EXIT_XNU_CORE_UNANALYZED = 2
# A kernelcache whose fileset entries carry NO symbols at all (every shipped iOS/iPadOS
# release cache since the symtab was dropped) cannot be diffed by this tool: `nm -n` emits
# only `Symbols for <kext>:` headers, so extents, skipped-fileset detection, export deltas
# and call-sequence anchors are all empty. That state used to be byte-indistinguishable
# from "analyzed, nothing changed" -- measured on 23F84__23G71 the artifact said
# `old=0 new=0 common text funcs` and `XNU_CORE_UNANALYZED=0`, and the pipeline counted the
# pair as a completed kernel diff. It is now its own exit status and its own trailer.
EXIT_NO_TEXT_SYMBOLS = 3
UNCHECKED_SUFFIXES = ("_unchecked", "_nocheck", "_unsafe", "_raw")
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_FUNCTION_STARTS = 0x26
LC_FILESET_ENTRY = 0x80000035
N_TYPE_SECT = 0x0E                 # nlist n_type & N_TYPE == N_SECT: symbol lives in a section
# arm64e GM builds add a uniform `bti c` to roughly half of all functions, so a per-function
# delta of exactly +4 carries no security signal on its own. Measured 26A5425a -> 26A428,
# com.apple.kernel: 78 of 97 changed anchor regions are +4-only.
BTI_PAD_DELTA = 4
# A kernelcache pair that crosses an arm64e toolchain bump rewrites the MAJORITY of functions
# with a uniform `+4 bti c` pad; real security fixes drown in that noise and the semantic
# candidate list is unreliable (measured 78/99 = 79% uniform-+4 on the cross-toolchain
# 26A5425a -> 26A428 beta->GM pair). When the BTI-pad fraction dominates the changed set the
# pipeline must prefer the SAME-TOOLCHAIN last-shipping-GM -> new-GM pair instead. The absolute
# floor keeps a tiny diff (a handful of changed functions) from being mislabelled contaminated.
CODEGEN_CONTAMINATION_RATIO = 0.5
CODEGEN_CONTAMINATION_MIN_FUNCS = 8
XNU_FUNC_TOPN = 40                 # ranked XNU-core semantic function rows printed
LIFETIME_RE = re.compile(
    r"kfree|zfree|IOFree|free_type|dealloc|release|retain|_ref_|zone_require|"
    r"cancel_wait|destroy|invalidate|abort|reap", re.I)
# Allocation-lifetime frees only (excludes retain/release/_ref_ ARC churn). A
# free-family token in the call-sequence delta is the double-free / UAF fix
# marker (CVE-2026-84558 shape); it ranks above pure retain/release churn.
FREE_RE = re.compile(r"kfree|zfree|IOFree|free_type|dealloc|destroy|reap", re.I)
# Memory-initialization primitives. A zeroing call is the compile-visible signature
# of "A memory initialization issue was addressed with improved memory handling"
# (CVE-2026-64775 shape), a distinct fix class from the free/retain/teardown verbs in
# LIFETIME_RE. bzero used to live in LIFETIME_RE, which routed every added ___bzero to
# the UAF channel as lifetime_hit=true and left the init class with no channel at all;
# it is a zeroing verb, not a teardown verb, so it belongs here. These are verb shapes,
# not a per-release target list.
INIT_RE = re.compile(r"bzero|memset|memzero|cc_clear|__bzero", re.I)
AUTH_RE = re.compile(
    r"kauth_|_suser$|priv_check|priv_granted|proc_check|^_mac_|_mac_check|"
    r"_cred_|entitlement|csr_check|task_conversion_eval|_authorize|_authorized|"
    r"audit_token|has_priv|is_root|access_check|permission", re.I)
CAPABILITY_GATE_RE = re.compile(
    r"_suser$|priv_check|priv_granted|_check_start|_check_register|_check_mount|"
    r"kauth_authorize|entitlement|csr_check|_check_privileged|_check_set", re.I)
USER_COPY_RE = re.compile(r"copyout|copyin|uiomove|sysctl_io|sysctl_out|copy_to_user", re.I)


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def load_commands(buf, base):
    if u32(buf, base) != 0xFEEDFACF:
        raise ValueError(f"not a 64-bit Mach-O at 0x{base:x}")
    off = base + 32
    for _ in range(u32(buf, base + 16)):
        cmd, size = u32(buf, off), u32(buf, off + 4)
        if size < 8 or off + size > len(buf):
            raise ValueError(f"invalid load command at 0x{off:x}")
        yield cmd, off, size
        off += size


def macho_fileset_entry(buf, name):
    for cmd, off, _size in load_commands(buf, 0):
        if cmd != LC_FILESET_ENTRY:
            continue
        string_off = off + u32(buf, off + 24)
        end = buf.find(b"\0", string_off)
        if end < 0:
            raise ValueError("unterminated fileset name")
        if buf[string_off:end].decode() == name:
            return u64(buf, off + 8), u64(buf, off + 16)
    raise ValueError(f"fileset entry {name} not found")


def macho_text_exec(buf, base):
    for cmd, off, _size in load_commands(buf, base):
        if cmd != LC_SEGMENT_64 or buf[off + 8:off + 24].rstrip(b"\0") != b"__TEXT_EXEC":
            continue
        section = off + 72
        for _ in range(u32(buf, off + 64)):
            if buf[section:section + 16].rstrip(b"\0") == b"__text":
                return u64(buf, section + 32), u64(buf, section + 40), u32(buf, section + 48)
            section += 80
    raise ValueError("__TEXT_EXEC.__text not found")


def macho_symbols(buf, base, section_ordinal=0):
    """addr -> first symbol name, optionally restricted to one section ordinal.

    `section_ordinal=0` keeps the historical behaviour (every N_SECT symbol). A non-zero
    ordinal selects symbols by the section they live in, which is how the XNU core is
    typed: `nm` mislabels every fileset-entry symbol `S`, but the nlist `n_sect` byte still
    names `(__TEXT_EXEC,__text)` for real code.
    """
    out = {}
    for cmd, off, _size in load_commands(buf, base):
        if cmd != LC_SYMTAB:
            continue
        symoff, nsyms, stroff = u32(buf, off + 8), u32(buf, off + 12), u32(buf, off + 16)
        for index in range(nsyms):
            sym = symoff + index * 16
            if buf[sym + 4] & N_TYPE_SECT != N_TYPE_SECT:
                continue
            if section_ordinal and buf[sym + 5] != section_ordinal:
                continue
            string = stroff + u32(buf, sym)
            end = buf.find(b"\0", string)
            if end < 0:
                raise ValueError("unterminated symbol name")
            out.setdefault(u64(buf, sym + 8), buf[string:end].decode())
    return out


def macho_section_ordinal(buf, base, segname, sectname):
    """1-based image-wide section index of (segname, sectname), or 0 when absent.

    This is the index the nlist `n_sect` byte carries, so it is the only way to type a
    symbol as code when nm's type letter is wrong.
    """
    ordinal = 0
    for cmd, off, _size in load_commands(buf, base):
        if cmd != LC_SEGMENT_64:
            continue
        segment = buf[off + 8:off + 24].rstrip(b"\0")
        section = off + 72
        for _ in range(u32(buf, off + 64)):
            ordinal += 1
            if segment == segname and buf[section:section + 16].rstrip(b"\0") == sectname:
                return ordinal
            section += 80
    return 0


def macho_code_anchors(buf, base):
    """addr -> [alias names] for every symbol in this image's (__TEXT_EXEC,__text).

    Aliases at one address are kept together so an extent cannot move between names when
    sort order changes across builds -- the same rule the nm lane applies in `nm_extents`.
    """
    ordinal = macho_section_ordinal(buf, base, b"__TEXT_EXEC", b"__text")
    if not ordinal:
        return {}
    anchors = collections.defaultdict(list)
    for cmd, off, _size in load_commands(buf, base):
        if cmd != LC_SYMTAB:
            continue
        symoff, nsyms, stroff = u32(buf, off + 8), u32(buf, off + 12), u32(buf, off + 16)
        for index in range(nsyms):
            sym = symoff + index * 16
            if buf[sym + 4] & N_TYPE_SECT != N_TYPE_SECT or buf[sym + 5] != ordinal:
                continue
            string = stroff + u32(buf, sym)
            end = buf.find(b"\0", string)
            if end < 0:
                raise ValueError("unterminated symbol name")
            anchors[u64(buf, sym + 8)].append(buf[string:end].decode())
    return {addr: sorted(set(names)) for addr, names in anchors.items()}


def uleb128(buf, off):
    result, shift = 0, 0
    while True:
        byte = buf[off]
        off += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, off
        shift += 7


def macho_function_starts(buf, base):
    """Exact function start vaddrs from LC_FUNCTION_STARTS, or [] when the image has none.

    Deltas are ULEB128 and accumulate from the image's first __TEXT segment vmaddr.
    """
    text_vmaddr, data = None, None
    for cmd, off, _size in load_commands(buf, base):
        if cmd == LC_SEGMENT_64 and text_vmaddr is None and \
                buf[off + 8:off + 24].rstrip(b"\0") == b"__TEXT":
            text_vmaddr = u64(buf, off + 24)
        elif cmd == LC_FUNCTION_STARTS:
            data = (u32(buf, off + 8), u32(buf, off + 12))
    if data is None or text_vmaddr is None or not data[1]:
        return []
    off, end, addr, starts = data[0], data[0] + data[1], text_vmaddr, []
    while off < end:
        delta, off = uleb128(buf, off)
        if delta == 0:
            break
        addr += delta
        starts.append(addr)
    return starts


def xnu_core_anchor_regions(path, kext):
    """name -> (region_size, per-function extents, successor alias set) for one fileset.

    Anchors are section-typed symbols; extents come from LC_FUNCTION_STARTS, so unexported
    statics are diffed POSITIONALLY inside the anchor region that contains them (an
    unexported leaf has no name of its own on either side, but it keeps its ordinal).
    Returns {} when either source is unavailable, which is what makes the channel report
    itself unusable instead of emitting an empty diff that reads as "nothing changed".
    """
    with open(path, "rb") as fh:
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            return _xnu_core_anchor_regions(buf, kext)


def _xnu_core_anchor_regions(buf, kext):
    _vmaddr, base = macho_fileset_entry(buf, kext)
    text_addr, text_size, _text_off = macho_text_exec(buf, base)
    text_end = text_addr + text_size
    anchors = {addr: names for addr, names in macho_code_anchors(buf, base).items()
               if text_addr <= addr < text_end}
    starts = sorted(a for a in macho_function_starts(buf, base) if text_addr <= a < text_end)
    if not anchors or not starts:
        return {}
    addrs = sorted(anchors)
    regions = {}
    for index, addr in enumerate(addrs):
        end = addrs[index + 1] if index + 1 < len(addrs) else text_end
        successor = "|".join(anchors[addrs[index + 1]]) if index + 1 < len(addrs) else ""
        low = bisect.bisect_left(starts, addr)
        high = bisect.bisect_left(starts, end)
        inside = starts[low:high]
        extents = tuple((inside[i + 1] if i + 1 < len(inside) else end) - inside[i]
                        for i in range(len(inside)))
        for name in anchors[addr]:
            regions[name] = (end - addr, extents, successor)
    return regions


def codegen_contaminated(bti_noise, changed):
    """True when a uniform arm64e `+4 bti c` pad dominates the changed set, marking the pair as
    a cross-toolchain diff whose semantic candidate rows are unreliable. Structured verdict: a
    downstream consumer keys off the emitted CODEGEN_CONTAMINATED flag, never a substring of the
    human-readable warning. A minimum absolute floor keeps a tiny diff from being mislabelled."""
    if changed <= 0 or bti_noise < CODEGEN_CONTAMINATION_MIN_FUNCS:
        return False
    return bti_noise >= CODEGEN_CONTAMINATION_RATIO * changed


def xnu_core_function_channel(old_path, new_path, kext):
    """Diff one fileset entry's anchor regions by exact per-function extents.

    Returns None when either side cannot supply section-typed anchors plus
    LC_FUNCTION_STARTS, so the caller can fall back and still report the coverage hole.
    """
    try:
        old = xnu_core_anchor_regions(old_path, kext)
        new = xnu_core_anchor_regions(new_path, kext)
    except (OSError, ValueError, struct.error, IndexError):
        return None
    if not old or not new:
        return None
    semantic, bti_noise, ambiguous = [], [], []
    for name in old.keys() & new.keys():
        old_size, old_ext, old_succ = old[name]
        new_size, new_ext, new_succ = new[name]
        if old_size == new_size and old_ext == new_ext:
            continue
        deltas = [b - a for a, b in zip(old_ext, new_ext)]
        if old_succ == new_succ and len(old_ext) == len(new_ext) and all(
                d in (0, BTI_PAD_DELTA) for d in deltas):
            bti_noise.append(name)
            continue
        if old_succ != new_succ or len(old_ext) != 1 or len(new_ext) != 1:
            # A moved neighbour or unnamed function inside the span makes attribution
            # to the named anchor unsafe. Keep the change visible without ranking it.
            ambiguous.append((abs(new_size - old_size), name, old_size, new_size))
            continue
        worst = max((abs(d) for d in deltas if d not in (0, BTI_PAD_DELTA)),
                    default=abs(new_size - old_size))
        semantic.append((worst, name, old_size, new_size, len(old_ext), len(new_ext)))
    semantic.sort(reverse=True)
    ambiguous.sort(reverse=True)
    changed = len(semantic) + len(bti_noise) + len(ambiguous)
    return {
        "removed": sorted(old.keys() - new.keys()),
        "added": sorted(new.keys() - old.keys()),
        "anchors": len(old.keys() & new.keys()),
        "changed": changed,
        "semantic": semantic,
        "bti_noise": len(bti_noise),
        "ambiguous": ambiguous,
        "codegen_contaminated": codegen_contaminated(len(bti_noise), changed),
    }


def emit_text_symbol_delta(kext, short, result):
    """Whole text symbols removed/added between builds (a fix that deletes vulnerable code
    or adds a replacement helper never shows up as a size change of a common function)."""
    removed, added = result.get("removed", []), result.get("added", [])
    print(f"# XNU-CORE TEXT-SYMBOL DELTA {kext}: old={result['anchors'] + len(removed)}"
          f" new={result['anchors'] + len(added)} +{len(added)} -{len(removed)}")
    for name in added:
        print(f"+FUNC {short:16s} {name}")
    for name in removed:
        print(f"-FUNC {short:16s} {name}")
    print(f"XNU_CORE_TEXT_SYMBOL_REMOVED={len(removed)}")


def emit_xnu_core_function_channel(kext, result):
    """Print one fileset's function-extent channel in the existing ranked row format."""
    short = kext.split(".")[-1]
    print(f"# XNU-CORE FUNC-DIFF {kext}: anchors={result['anchors']}"
          f" changed={result['changed']} bti_noise={result['bti_noise']}"
          f" ambiguous={len(result['ambiguous'])} semantic={len(result['semantic'])}")
    print(f"XNU_CORE_FUNC_ANALYZED=1 kext={kext}")
    print(f"XNU_CORE_FUNC_SEMANTIC={len(result['semantic'])}")
    print(f"XNU_CORE_FUNC_BTI_NOISE={result['bti_noise']}")
    contaminated = result.get("codegen_contaminated", False)
    print(f"XNU_CORE_FUNC_CODEGEN_CONTAMINATED={1 if contaminated else 0}")
    if contaminated:
        print(f"# XNU-CORE CODEGEN-CONTAMINATED {kext}: {result['bti_noise']}/{result['changed']}"
              f" changed regions are a uniform +{BTI_PAD_DELTA} BTI pad; this pair crosses an"
              f" arm64e toolchain bump and the semantic rows are unreliable. Re-diff the"
              f" SAME-TOOLCHAIN last-shipping-GM -> new-GM pair and prefer its candidate list.")
    for _worst, name, old_size, new_size, old_funcs, new_funcs in result["semantic"][:XNU_FUNC_TOPN]:
        delta = new_size - old_size
        # `+` rows stay parseable by variant-kernel-diff.py GREW_ROW_RE. A SHRINKING region
        # is still a real fix signal (regalloc after an added zero-fill or early return), so
        # it is printed with its own sign rather than dropped.
        sign = "+" if delta > 0 else ""
        print(f"{sign}{delta:<5d} {old_size:>5d}->{new_size:<5d} {short:16s} {name}"
              f" funcs={old_funcs}->{new_funcs}")
    # APPLEWORM: incomplete-fix scanner leaf feed (xnu-core semantic channel)
    for _ifs_row in result["semantic"][:XNU_FUNC_TOPN]:
        _ifs_emit_leaf(_ifs_row[1], kext, _ifs_row[3] - _ifs_row[2])
    emit_text_symbol_delta(kext, short, result)
    if result["ambiguous"]:
        print(f"# XNU-CORE FUNC LAYOUT-AMBIGUOUS: {len(result['ambiguous'])} region(s) with"
              f" a changed successor or multiple functions; the extent measures the gap")
        for _magnitude, name, old_size, new_size in result["ambiguous"][:XNU_FUNC_TOPN]:
            print(f"?{new_size - old_size:<5d} {old_size:>5d}->{new_size:<5d} {short:16s} {name}")


def xnu_image(path):
    with open(path, "rb") as fh:
        buf = fh.read()
    _vmaddr, base = macho_fileset_entry(buf, "com.apple.kernel")
    text_addr, text_size, text_off = macho_text_exec(buf, base)
    return buf, text_addr, text_size, text_off, macho_symbols(buf, base)


GUARD_COUNTER_KEYS = ("cond", "cmp", "ccmp", "csel", "store")
XNU_GUARD_SPAN_CAP = 1 << 20


def arm64_cond_branch(word):
    return ((word & 0xFF000010) == 0x54000000 or     # B.cond
            (word & 0x7E000000) in (0x34000000,      # CBZ/CBNZ
                                    0x36000000))     # TBZ/TBNZ


def arm64_compare(word):
    if (word & 0x1F) != 31:
        return False
    # CMP/CMN aliases: SUBS/ADDS immediate, shifted-register, and extended-register.
    return ((word & 0x7F800000) in (0x31000000, 0x71000000) or
            (word & 0x7F200000) in (0x2B000000, 0x2B200000,
                                    0x6B000000, 0x6B200000))


def arm64_ccmp(word):
    return (word & 0x3FE00000) == 0x3A400000


def arm64_csel_family(word):
    return (word & 0x3FE00000) == 0x1A800000


def arm64_store(word):
    # Repaired predicate from the validated clamp census: integer STR/STUR/STP/STNP plus
    # SIMD 128-bit STR/STP stores. The older prototype undercounted STUR and SIMD stores,
    # which mislabels write-guard rows as read-shaped.
    if (word & 0x3B000000) == 0x39000000:
        opc = (word >> 22) & 3
        simd = (word >> 26) & 1
        return opc == 0 or (simd and opc == 2)
    if (word & 0x3B000000) == 0x38000000:
        opc = (word >> 22) & 3
        simd = (word >> 26) & 1
        return opc == 0 or (simd and opc in (0, 2))
    if (word & 0x3B000000) in (0x28000000, 0x29000000, 0x2C000000, 0x2D000000) and \
            (word & 0x00400000) == 0:
        return True
    return False


def arm64_guard_counts(word):
    counts = collections.Counter()
    if arm64_cond_branch(word):
        counts["cond"] += 1
    if arm64_compare(word):
        counts["cmp"] += 1
    if arm64_ccmp(word):
        counts["ccmp"] += 1
    if arm64_csel_family(word):
        counts["csel"] += 1
    if arm64_store(word):
        counts["store"] += 1
    return counts


def xnu_region_sequences(path, common_names):
    buf, text_addr, text_size, text_off, symbols = xnu_image(path)
    _vmaddr, base = macho_fileset_entry(buf, "com.apple.kernel")
    starts = sorted(a for a in macho_function_starts(buf, base)
                    if text_addr <= a < text_addr + text_size)
    name_to_addr = {name: addr for addr, name in symbols.items() if name in common_names}
    anchors = sorted((addr, name) for name, addr in name_to_addr.items())
    anchor_addrs = [row[0] for row in anchors]
    regions, unresolved, sizes, successors, counters, meta = {}, {}, {}, {}, {}, {}
    named_sizes, named_successors = {}, {}
    all_addrs = sorted(symbols)
    for index, (addr, name) in enumerate(anchors):
        end = anchors[index + 1][0] if index + 1 < len(anchors) else text_addr + text_size
        inside = starts[bisect.bisect_left(starts, addr):bisect.bisect_left(starts, end)]
        following = bisect.bisect_right(all_addrs, addr)
        successor = symbols[all_addrs[following]] if following < len(all_addrs) else ""
        named_sizes[name] = end - addr
        named_successors[name] = successor
        for ordinal, start in enumerate(inside):
            key = name if ordinal == 0 and start == addr else f"{name}+static{ordinal}"
            regions[key] = []
            unresolved[key] = 0
            counters[key] = collections.Counter()
            sizes[key] = (inside[ordinal + 1] if ordinal + 1 < len(inside) else end) - start
            successors[key] = successor
            meta[key] = (start, len(inside))
    text = memoryview(buf)[text_off:text_off + text_size]
    for offset in range(0, len(text) - 3, 4):
        word = struct.unpack_from("<I", text, offset)[0]
        pc = text_addr + offset
        anchor_index = bisect.bisect_right(anchor_addrs, pc) - 1
        if anchor_index < 0:
            continue
        addr, name = anchors[anchor_index]
        start_index = bisect.bisect_right(starts, pc) - 1
        if start_index < 0 or starts[start_index] < addr:
            continue
        ordinal = start_index - bisect.bisect_left(starts, addr)
        region = name if ordinal == 0 and starts[start_index] == addr else f"{name}+static{ordinal}"
        if region not in regions:
            continue
        counts = arm64_guard_counts(word)
        if counts:
            counters[region].update(counts)
        if word >> 26 != 0x25:
            continue
        imm = word & 0x03FFFFFF
        if imm & 0x02000000:
            imm -= 0x04000000
        callee = symbols.get(pc + imm * 4)
        if callee is not None:
            regions[region].append(callee)
        else:
            # A `bl` into an UNEXPORTED helper. The name map cannot resolve it, so the
            # resolvable sequence is unchanged even when the call graph moved. Counting
            # these keeps inline-guard patches (whose new callees are all unexported)
            # from reducing to "sequence identical" and vanishing.
            unresolved[region] += 1
    named_unresolved = {}
    for key, count in unresolved.items():
        parent = key.split("+static", 1)[0]
        named_unresolved[parent] = named_unresolved.get(parent, 0) + count
    named_counters = {}
    for key, counts in counters.items():
        parent = key.split("+static", 1)[0]
        named_counters.setdefault(parent, collections.Counter()).update(counts)
    return regions, sizes, successors, unresolved, meta, (
        named_sizes, named_successors, named_unresolved, named_counters)


def sequence_delta(old_calls, new_calls):
    deleted, inserted = [], []
    for tag, old_start, old_end, new_start, new_end in difflib.SequenceMatcher(
            None, old_calls, new_calls, autojunk=False).get_opcodes():
        if tag in ("delete", "replace"):
            deleted.extend(old_calls[old_start:old_end])
        if tag in ("insert", "replace"):
            inserted.extend(new_calls[new_start:new_end])
    return sorted(set(deleted)), sorted(set(inserted))


def gained_matching_calls(old_calls, new_calls, pattern):
    """Names whose call count increased, filtered by a semantic symbol predicate."""
    old_counts, new_counts = collections.Counter(old_calls), collections.Counter(new_calls)
    return sorted(name for name, count in new_counts.items()
                  if count > old_counts[name] and pattern.search(name))


def run_xnu_callseq(old_path, new_path):
    """Print the XNU-core call-sequence delta. Returns False when the pair has no anchors."""
    old_symbols = set(xnu_image(old_path)[4].values())
    new_symbols = set(xnu_image(new_path)[4].values())
    print(f"XNU_CORE_CALLSEQ_SYMBOLIZED={1 if old_symbols and new_symbols else 0}"
          f" old_anchor_syms={len(old_symbols)} new_anchor_syms={len(new_symbols)}")
    if not old_symbols or not new_symbols:
        # No anchors on one side: every region set is empty and the comparison is vacuous.
        # Emitting REGIONS_CHANGED=0 here would claim the sequences were compared.
        return False
    common = old_symbols & new_symbols
    old_regions, old_sizes, old_succ, old_unres, old_meta, old_named = xnu_region_sequences(old_path, common)
    new_regions, new_sizes, new_succ, new_unres, new_meta, new_named = xnu_region_sequences(new_path, common)
    changed = []
    for region in sorted(set(old_regions) | set(new_regions)):
        old_calls, new_calls = old_regions.get(region, []), new_regions.get(region, [])
        if old_calls == new_calls:
            continue
        deleted, inserted = sequence_delta(old_calls, new_calls)
        changed.append((region, old_calls, new_calls, deleted, inserted))
    named_callseq_changed = {region.split("+static", 1)[0] for region, *_rest in changed}
    print(f"XNU_CORE_CALLSEQ_REGIONS_CHANGED={len(changed)}")
    auth_rows = []
    lifetime_rows = []
    init_rows = []
    usercopy_rows = []
    for region, old_calls, new_calls, deleted, inserted in changed:
        old_addr, old_count = old_meta.get(region, (0, 0))
        new_addr, new_count = new_meta.get(region, (0, 0))
        ambiguous = (not old_addr or not new_addr or old_count != 1 or new_count != 1
                     or old_succ.get(region) != new_succ.get(region))
        auth_gained = gained_matching_calls(old_calls, new_calls, AUTH_RE)
        auth_lost = gained_matching_calls(new_calls, old_calls, AUTH_RE)
        copy_sink = any(USER_COPY_RE.search(name) for name in new_calls)
        capability_gate = any(CAPABILITY_GATE_RE.search(name) for name in auth_gained)
        print(f"region={region}")
        print(f"old_vaddr=0x{old_addr:x}")
        print(f"new_vaddr=0x{new_addr:x}")
        print(f"region_ambiguous={'true' if ambiguous else 'false'}")
        print(f"old_calls={len(old_calls)}")
        print(f"new_calls={len(new_calls)}")
        print(f"region_size_old={old_sizes.get(region, 0)}")
        print(f"region_size_new={new_sizes.get(region, 0)}")
        print(f"unresolved_calls_old={old_unres.get(region, 0)}")
        print(f"unresolved_calls_new={new_unres.get(region, 0)}")
        print(f"low_signal={'true' if max(len(old_calls), len(new_calls)) > 150 else 'false'}")
        print(f"del={','.join(deleted)}")
        print(f"ins={','.join(inserted)}")
        lifetime_hit = any(LIFETIME_RE.search(x) for x in deleted + inserted)
        free_delta = any(FREE_RE.search(x) for x in deleted + inserted)
        init_hit = any(INIT_RE.search(x) for x in deleted + inserted)
        # User-copy redaction channel: an information-disclosure fix replaces a real value
        # with a constant before it crosses a user-copy sink (copyout/copyin/uiomove/...).
        # The signal is a user-copy callee that appears on exactly one side of the region's
        # call sequence -- pure reordering (same callee in both ins and del) must not fire.
        # This channel is independent of auth-gained and of size-delta sign: CVE-2026-43754
        # shrank by 196 bytes and gains no auth call, yet the redaction leaf is detectable here.
        usercopy_delta = sorted(
            {c for c in set(inserted) ^ set(deleted) if USER_COPY_RE.search(c)})
        usercopy_hit = bool(usercopy_delta)
        print(f"lifetime_hit={'true' if lifetime_hit else 'false'}")
        print(f"init_hit={'true' if init_hit else 'false'}")
        print(f"usercopy_hit={'true' if usercopy_hit else 'false'}")
        print(f"usercopy_delta={','.join(usercopy_delta)}")
        if lifetime_hit:
            lifetime_rows.append((region, deleted, inserted, free_delta))
        if init_hit and not ambiguous:
            init_rows.append((region, deleted, inserted))
        if usercopy_hit:
            usercopy_rows.append((region, usercopy_delta))
        print(f"authcheck_hit={'true' if auth_gained else 'false'}")
        print(f"auth_gained={','.join(auth_gained)}")
        print(f"auth_lost={','.join(auth_lost)}")
        if auth_gained and not ambiguous:
            auth_rows.append((region, auth_gained, copy_sink, capability_gate))
    sensitive_rows = [row for row in auth_rows if row[2]]
    capability_rows = [row for row in auth_rows if row[3]]
    print(f"XNU_CORE_AUTH_CHECK_INSERTION_REGIONS={len(auth_rows)}")
    print(f"XNU_CORE_SENSITIVE_DATA_ACCESS_REGIONS={len(sensitive_rows)}")
    print(f"XNU_CORE_CAPABILITY_GATE_REGIONS={len(capability_rows)}")
    for region, gained, _copy_sink, _capability_gate in auth_rows:
        print(f"auth_insertion region={region} auth_gained={','.join(gained)}")
    for region, gained, _copy_sink, _capability_gate in sensitive_rows:
        print(f"sensitive_data_access region={region} auth_gained={','.join(gained)}")
    for region, gained, _copy_sink, _capability_gate in capability_rows:
        print(f"capability_gate region={region} auth_gained={','.join(gained)}")
    # Lifetime channel: mirror the auth channel so a double-free / UAF remedy
    # (a removed kfree/zfree, a moved dealloc) rises into a ranked, aggregated
    # signal instead of a per-region boolean buried in the dump. free_delta rows
    # (allocation frees) sort above pure retain/release churn.
    lifetime_rows.sort(key=lambda r: (not r[3], r[0]))
    print(f"XNU_CORE_LIFETIME_CHANGE_REGIONS={len(lifetime_rows)}")
    print(f"XNU_CORE_LIFETIME_FREE_DELTA_REGIONS={sum(1 for r in lifetime_rows if r[3])}")
    for region, deleted, inserted, free_delta in lifetime_rows:
        print(f"lifetime_change region={region} free_delta={'true' if free_delta else 'false'} "
              f"del={','.join(deleted)} ins={','.join(inserted)}")
    # Init channel: an added zeroing call (bzero/memset/...) is the "memory initialization
    # issue ... improved memory handling" fix class, distinct from the lifetime/UAF class.
    # The counter lets a consumer tell "zero init-class anchors" from "channel never ran",
    # the same contract as XNU_CORE_UNANALYZED and XNU_CORE_LIFETIME_CHANGE_REGIONS.
    init_rows.sort(key=lambda r: r[0])
    print(f"XNU_CORE_INIT_CLASS_ANCHORS={len(init_rows)}")
    for region, deleted, inserted in init_rows:
        print(f"init_class region={region} zeroing_calls={len(deleted)}->{len(inserted)} "
              f"del={','.join(deleted)} ins={','.join(inserted)}")
    usercopy_rows.sort(key=lambda r: r[0])
    print(f"XNU_CORE_USERCOPY_ANCHORS={len(usercopy_rows)}")
    for region, usercopy_delta in usercopy_rows:
        print(f"usercopy_redaction region={region} usercopy_delta={','.join(usercopy_delta)}")
    emit_xnu_growth_channels(old_named[0], new_named[0], old_named[1], new_named[1],
                             old_named[2], new_named[2])
    emit_xnu_guard_channels(old_named[0], new_named[0], old_named[1], new_named[1],
                            old_named[3], new_named[3], named_callseq_changed)
    return True


def emit_xnu_guard_channels(old_sizes, new_sizes, old_succ, new_succ, old_counts, new_counts,
                            named_callseq_changed):
    """Emit inline guard insertion/removal census over XNU named anchor regions.

    This is the "improved bounds checking" channel: compare/ccmp plus conditional
    branch/csel deltas, split by store delta so OOB-write and OOB-read CVE rows do not
    share one undifferentiated pool. It deliberately stays in the body-changed pool:
    size-stable opcode churn is counted by neither ranked row nor coverage gate.
    """
    rows = []
    shrank = []
    for region in sorted(old_sizes.keys() & new_sizes.keys()):
        old_size, new_size = old_sizes[region], new_sizes[region]
        size_delta = new_size - old_size
        if size_delta == 0 or max(old_size, new_size) >= XNU_GUARD_SPAN_CAP:
            continue
        if old_succ.get(region) != new_succ.get(region):
            continue
        old_ctr = old_counts.get(region, collections.Counter())
        new_ctr = new_counts.get(region, collections.Counter())
        delta = {key: new_ctr.get(key, 0) - old_ctr.get(key, 0) for key in GUARD_COUNTER_KEYS}
        # A guard is a newly inserted conditional decision on the clamped value. That decision
        # can be a conditional BRANCH (cond: b.cond/cbz/tbz) or a BRANCHLESS conditional select
        # (csel/csinc/csinv): the canonical `mov #CAP; cmp val,#CAP; csel val,val,#CAP,lt` min()
        # clamp adds a compare and a csel but NO branch. Gating on delta["cond"] alone dropped
        # every branchless bounds clamp, including the shipped `np->n_fhsize` clamp added to
        # _nfs3_{get,set,un}lock_rpc (a +cmp+csel body growth with cond delta 0). The compare
        # conjunction below still requires a NEW cmp, so a bare conditional-move for non-bounds
        # logic (no added compare) does not qualify.
        guard_delta = delta["cond"] + delta["csel"]
        compare_delta = delta["cmp"]
        if guard_delta <= 0 or compare_delta <= 0:
            continue
        callseq_changed = region in named_callseq_changed
        row = (size_delta, region, old_size, new_size, delta, callseq_changed)
        if size_delta > 0:
            rows.append(row)
        else:
            shrank.append(row)
    grew = [row for row in rows if row[0] > 0]
    blind = [row for row in rows if not row[5]]
    write_class = [row for row in blind if row[4]["store"] > 0]
    read_class = [row for row in blind if row[4]["store"] == 0]
    store_removed = [row for row in blind if row[4]["store"] < 0]
    print(f"XNU_CORE_GUARD_CANDIDATES={len(rows)}")
    print(f"XNU_CORE_GUARD_CALLSEQ_BLIND={len(blind)}")
    print(f"XNU_CORE_GUARD_BODY_CHANGED={len(rows)}")
    print(f"XNU_CORE_GUARD_WRITE_CLASS={len(write_class)}")
    print(f"XNU_CORE_GUARD_READ_CLASS={len(read_class)}")
    print(f"XNU_CORE_GUARD_STORE_REMOVED={len(store_removed)}")
    print(f"XNU_CORE_GUARD_WRITE_SHAPED={len(write_class)}")
    print(f"XNU_CORE_GUARD_READ_SHAPED={len(read_class)}")
    print(f"XNU_CORE_GUARD_SHRANK_CANDIDATES={len(shrank)}")
    print(f"XNU_CORE_GUARD_SHRANK_CALLSEQ_BLIND={sum(1 for row in shrank if not row[5])}")

    def guard_rank_key(row):
        return (abs(row[0]), row[1])

    def emit_row(kind, row):
        size_delta, region, old_size, new_size, delta, callseq_changed = row
        sign = "+" if size_delta > 0 else ""
        fields = " ".join(f"{key}{delta[key]:+d}" for key in GUARD_COUNTER_KEYS)
        print(f"guard_{kind} {sign}{size_delta:<5d} {old_size:>5d}->{new_size:<5d}"
              f" {'kernel':16s} {region} {fields}"
              f" callseq_changed={'true' if callseq_changed else 'false'}")

    for row in sorted(write_class, key=guard_rank_key)[:XNU_GROWTH_TOPN]:
        emit_row("write", row)
    for row in sorted(read_class, key=guard_rank_key)[:XNU_GROWTH_TOPN]:
        emit_row("read", row)
    for row in sorted(shrank, key=guard_rank_key)[:XNU_GROWTH_TOPN]:
        emit_row("shrank", row)


def emit_xnu_growth_channels(old_sizes, new_sizes, old_succ, new_succ, old_unres, new_unres):
    """Emit XNU-core region growth and unresolved-call deltas as INDEPENDENT channels.

    Both signals were already computed and then discarded: `run_xnu_callseq` printed sizes
    only inside the changed-region loop, and a `bl` to an unexported callee resolved to
    None and was dropped. That is why an inline-guard patch is invisible in every XNU lane
    -- it adds no export (so the export-delta lane emits nothing), its new callees are all
    unexported (so the resolvable call sequence is unchanged), and `nm` types XNU-core
    exports `S` so `nm_extents()` drops the fileset as stripped. Measured instance:
    `_proc_getexecutablevnode` 76 -> 304 bytes across 25F84 -> 25G72 (CVE-2026-64700),
    reported by zero channels before this function existed.

    Growth is split by successor identity exactly as the kext lane splits GREW from
    LAYOUT-AMBIGUOUS, and ranked rows use the same row format so existing consumers
    (`GREW_ROW_RE` in variant-kernel-diff.py) parse them with no change.
    """
    grew, ambiguous = [], []
    for region in old_sizes.keys() & new_sizes.keys():
        delta = new_sizes[region] - old_sizes[region]
        if delta <= 0:
            continue
        row = (delta, region, old_sizes[region], new_sizes[region])
        (grew if old_succ.get(region) == new_succ.get(region) else ambiguous).append(row)
    grew.sort(reverse=True)
    ambiguous.sort(reverse=True)
    tight = [row for row in grew if row[2] < XNU_TIGHT_BAND]
    wide = [row for row in grew if row[2] >= XNU_TIGHT_BAND]
    print(f"XNU_CORE_REGION_GREW={len(grew) + len(ambiguous)}")
    print(f"XNU_CORE_REGION_GREW_TIGHT={len(tight)}")
    print(f"XNU_CORE_REGION_GREW_WIDE={len(wide)}")
    print(f"XNU_CORE_REGION_GREW_AMBIGUOUS={len(ambiguous)}")
    print(f"XNU_CORE_REGION_GREW_TIGHT_TRUNCATED={max(0, len(tight) - XNU_GROWTH_TOPN)}")
    print(f"XNU_CORE_REGION_GREW_WIDE_TRUNCATED={max(0, len(wide) - XNU_GROWTH_TOPN)}")
    print(f"XNU_CORE_REGION_GREW_AMBIGUOUS_TRUNCATED={max(0, len(ambiguous) - XNU_GROWTH_TOPN)}")
    for delta, region, old_size, new_size in tight[:XNU_GROWTH_TOPN]:
        print(f"+{delta:<5d} {old_size:>5d}->{new_size:<5d} {'kernel':16s} {region}")
    for delta, region, old_size, new_size in wide[:XNU_GROWTH_TOPN]:
        print(f"wide_growth +{delta:<5d} {old_size:>5d}->{new_size:<5d} {'kernel':16s} {region}")
    if ambiguous:
        print(f"# XNU-CORE LAYOUT-AMBIGUOUS: {len(ambiguous)} region(s) whose successor symbol"
              f" differs across the pair; the extent measures the gap, not the body")
        for delta, region, old_size, new_size in ambiguous[:XNU_GROWTH_TOPN]:
            print(f"?{delta:<5d} {old_size:>5d}->{new_size:<5d} {'kernel':16s} {region}")
    # Second channel: a region whose count of calls into UNEXPORTED helpers moved is a
    # call-graph delta even when every resolvable callee name matched, so it cannot be
    # reported by REGIONS_CHANGED above.
    unres_delta = sorted(
        ((abs(new_unres[r] - old_unres[r]), r, old_unres[r], new_unres[r])
         for r in old_unres.keys() & new_unres.keys() if new_unres[r] != old_unres[r]),
        reverse=True)
    print(f"XNU_CORE_UNRESOLVED_DELTA_REGIONS={len(unres_delta)}")
    print(f"XNU_CORE_UNRESOLVED_DELTA_TRUNCATED={max(0, len(unres_delta) - XNU_GROWTH_TOPN)}")
    for _magnitude, region, old_count, new_count in unres_delta[:XNU_GROWTH_TOPN]:
        print(f"unresolved_delta region={region}"
              f" unresolved_calls_old={old_count} unresolved_calls_new={new_count}")


if len(sys.argv) > 1 and sys.argv[1] == "--xnu-callseq":
    if len(sys.argv) != 4:
        raise SystemExit("usage: kernel-func-diff.py --xnu-callseq <old_kernelcache> <new_kernelcache>")
    try:
        symbolized = run_xnu_callseq(sys.argv[2], sys.argv[3])
    except (OSError, ValueError, struct.error) as exc:
        sys.stderr.write(f"xnu callseq failed: {exc}\n")
        raise SystemExit(2)
    raise SystemExit(0 if symbolized else EXIT_NO_TEXT_SYMBOLS)


if len(sys.argv) > 1 and sys.argv[1] == "--xnu-guard":
    if len(sys.argv) != 4:
        raise SystemExit("usage: kernel-func-diff.py --xnu-guard <old_kernelcache> <new_kernelcache>")
    try:
        symbolized = run_xnu_callseq(sys.argv[2], sys.argv[3])
    except (OSError, ValueError, struct.error) as exc:
        sys.stderr.write(f"xnu guard failed: {exc}\n")
        raise SystemExit(2)
    raise SystemExit(0 if symbolized else EXIT_NO_TEXT_SYMBOLS)


def sibling_family(name, pool):
    """Longest `_`-delimited prefix of `name` that already has siblings in `pool`.

    Derived from the symbol text and the build's own export set -- no hardcoded prefix
    list. `_upl_phys_page` added against a pool holding `_upl_dirty_page` / `_upl_get_size`
    resolves to `_upl_`, which is the context that makes a new accessor readable as a
    check-plus-bypass pair rather than an isolated name.
    """
    tokens = name.split("_")
    for i in range(len(tokens) - 1, 1, -1):
        prefix = "_".join(tokens[:i]) + "_"
        siblings = sorted(s for s in pool if s.startswith(prefix) and s != name)
        if siblings:
            return prefix, siblings
    return "", []


def bounds_check_splits(added, new_addrs):
    """Return co-added checked/bypass export pairs with their build-derived addresses."""
    splits = []
    for bypass in sorted(added):
        suffix = next((s for s in UNCHECKED_SUFFIXES if bypass.endswith(s)), "")
        if not suffix:
            continue
        base = bypass[:-len(suffix)]
        if base in added:
            splits.append((base, new_addrs.get(base, 0), bypass, new_addrs.get(bypass, 0)))
    return splits


def export_delta(kext, old_pool, new_pool, new_addrs):
    """Lines for one stripped fileset's KPI export set delta, or None if undiffable.

    Undiffable means the entry is absent (or symbol-less) on one side of the pair, so an
    empty delta would be indistinguishable from an unchanged one.
    """
    if not old_pool or not new_pool:
        return None
    added = sorted(new_pool - old_pool)
    removed = sorted(old_pool - new_pool)
    lines = [f"# XNU-CORE EXPORT DELTA {kext}: old={len(old_pool)} new={len(new_pool)}"
             f" +{len(added)} -{len(removed)}"]
    for name in added:
        lines.append(f"+EXPORT {kext.split('.')[-1]:16s} {name}")
        prefix, siblings = sibling_family(name, old_pool)
        if siblings:
            shown = " ".join(siblings[:MAX_FAMILY])
            more = f" (+{len(siblings) - MAX_FAMILY} more)" if len(siblings) > MAX_FAMILY else ""
            lines.append(f"#   family {prefix}: {shown}{more}")
    for name in removed:
        lines.append(f"-EXPORT {kext.split('.')[-1]:16s} {name}")
    splits = bounds_check_splits(set(added), new_addrs)
    lines.append(f"XNU_CORE_BOUNDS_CHECK_SPLITS={len(splits)}")
    for base, base_addr, bypass, bypass_addr in splits:
        lines.extend([
            "anchor_class=bounds-check-split",
            f"base_sym={base}",
            f"base_vaddr=0x{base_addr:x}",
            f"unchecked_sym={bypass}",
            f"unchecked_vaddr=0x{bypass_addr:x}",
        ])
    return lines


def nm_extents(kc):
    """kext -> {name: (size, successor_name)} using text symbols only.

    Returns (extents, skipped, syms) where skipped names fileset entries that carry symbols
    but no text symbols, i.e. stripped entries whose extents would be fabricated, and syms
    maps every fileset entry to the full set of symbol names nm reported for it. For a
    stripped fileset that set IS its KPI export set, which is the only diffable signal the
    image still carries for that entry.
    """
    try:
        out = subprocess.run(["nm", "-n", kc], capture_output=True, text=True, timeout=400).stdout
    except Exception as e:
        sys.stderr.write(f"nm failed on {kc}: {e}\n"); return {}, [], {}, {}
    per_kext = collections.defaultdict(list)   # kext -> [(addr, name)] text symbols
    syms = collections.defaultdict(set)        # kext -> {every symbol name nm reported}
    sym_addrs = collections.defaultdict(dict)  # kext -> {symbol name: virtual address}
    seen_kext = set()
    kext = "com.apple.kernel"
    for line in out.splitlines():
        m = re.match(r"Symbols for (\S+?):?\s*$", line)
        if m:
            kext = m.group(1).rstrip(":"); continue
        p = line.split()
        if len(p) >= 3 and re.fullmatch(r"[0-9a-fA-F]{8,}", p[0]):
            seen_kext.add(kext)
            name = " ".join(p[2:])
            syms[kext].add(name)
            sym_addrs[kext][name] = int(p[0], 16)
            if p[1] in TEXT_TYPES:
                per_kext[kext].append((int(p[0], 16), " ".join(p[2:])))
    extents = {}
    for kext, lst in per_kext.items():
        by_addr = collections.defaultdict(list)
        for addr, name in lst:
            by_addr[addr].append(name)
        addrs = sorted(by_addr)
        for i in range(len(addrs) - 1):
            addr, nxt = addrs[i], addrs[i + 1]
            sz = nxt - addr
            if not (0 < sz < MAX_FUNC_SIZE):
                continue
            # One extent per ADDRESS, shared by every alias at it, and identified by the
            # successor address's full alias set so a successor that gained/lost an alias
            # is not mistaken for the same boundary.
            successor = "|".join(sorted(by_addr[nxt]))
            for name in by_addr[addr]:
                extents[(kext, name)] = (sz, successor)
    skipped = sorted(k for k in seen_kext if not per_kext.get(k))
    return extents, skipped, dict(syms), dict(sym_addrs)

def decompressed_kernelcache(path):
    """Prefer a staged Mach-O sibling when the supplied cache is still packed."""
    try:
        with open(path, "rb") as source:
            if source.read(4) == b"\xcf\xfa\xed\xfe":
                return path
        sibling = path + ".decompressed"
        with open(sibling, "rb") as candidate:
            if candidate.read(4) == b"\xcf\xfa\xed\xfe":
                return sibling
    except OSError:
        pass
    return path


old_kc, new_kc = (decompressed_kernelcache(path) for path in sys.argv[1:3])
topn = int(sys.argv[3]) if len(sys.argv) > 3 else 40
namefilter = re.compile(sys.argv[4], re.I) if len(sys.argv) > 4 else None

old, old_skipped, old_syms, old_sym_addrs = nm_extents(old_kc)
new, new_skipped, new_syms, new_sym_addrs = nm_extents(new_kc)
skipped_kexts = set(old_skipped) | set(new_skipped)
channels = {}
for kext in sorted((set(old_syms) & set(new_syms)) | skipped_kexts):
    channels[kext] = xnu_core_function_channel(old_kc, new_kc, kext)
analyzed_kexts = {kext for kext, channel in channels.items() if channel is not None}
grew, ambiguous = [], []
for key in set(old) & set(new):
    old_sz, old_succ = old[key]
    new_sz, new_succ = new[key]
    d = new_sz - old_sz
    if d <= 0:
        continue
    kext, name = key
    if kext in analyzed_kexts:
        continue
    if namefilter and not namefilter.search(name):
        continue
    (grew if old_succ == new_succ else ambiguous).append((d, kext, name, old_sz, new_sz))
grew.sort(reverse=True)
ambiguous.sort(reverse=True)

matching = f" matching /{sys.argv[4]}/" if namefilter else ""
print(f"# old={len(old)} new={len(new)} common text funcs; {len(grew)} GREW"
      f" (patch-added-guard candidates){matching}")
# Structured symbolization coverage, printed before any ranked row so a consumer can decide
# whether the rest of this artifact is evidence at all. `symbolized` is derived from the
# symbol volume nm actually returned for each side, never from a name, path, or platform.
symbolized = bool(old_syms) and bool(new_syms)
print(f"KERNEL_FUNC_DIFF_SYMBOLIZED={1 if symbolized else 0}"
      f" old_symbol_filesets={len(old_syms)} new_symbol_filesets={len(new_syms)}"
      f" old_text_funcs={len(old)} new_text_funcs={len(new)}")
unanalyzed = []
for kext in sorted(channels):
    # Exact extents are the primary channel for every fileset that has anchors and
    # LC_FUNCTION_STARTS. nm-skipped filesets still get export-delta coverage below;
    # symbolized filesets fall back to raw nm growth only when exact extents are absent.
    channel = channels[kext]
    if channel is None:
        if kext not in skipped_kexts:
            continue  # Symbolized filesets retain the raw nm extent channel.
        print(f"# SKIPPED {kext}: no local text symbols (stripped fileset)")
        # Distinct from "analyzed, nothing changed": zero function rows with this trailer
        # at 0 means the channel never ran, which XNU_CORE_UNANALYZED alone cannot say
        # once the export-delta fallback succeeds.
        print(f"XNU_CORE_FUNC_ANALYZED=0 kext={kext}")
    else:
        emit_xnu_core_function_channel(kext, channel)
    if kext not in skipped_kexts:
        continue  # Export-set fallback is only for nm-skipped filesets.
    # The KPI export-set delta stays an INDEPENDENT channel rather than a fallback: a
    # co-added `_x`/`_x_unchecked` pair is a bounds-check split that the function channel
    # cannot see (the split adds an export, not a body delta), and it is computed from the
    # nm pass already paid for.
    lines = export_delta(kext, old_syms.get(kext, set()), new_syms.get(kext, set()),
                         new_sym_addrs.get(kext, {}))
    if lines is None:
        if channel is None:
            unanalyzed.append(kext)
        print(f"# XNU-CORE EXPORT DELTA {kext}: UNAVAILABLE"
              f" (fileset carries no symbols on one side of the pair)")
        continue
    for line in lines:
        print(line)
for d, kext, name, o, n in grew[:topn]:
    print(f"+{d:<5d} {o:>5d}->{n:<5d} {kext.split('.')[-1]:16s} {name}")
    _ifs_emit_leaf(name, kext, d)  # APPLEWORM: incomplete-fix scanner leaf feed (module grew channel)
if ambiguous:
    print(f"# LAYOUT-AMBIGUOUS: {len(ambiguous)} row(s) whose successor symbol differs"
          f" across the pair; the extent measures the gap, not the body")
    for d, kext, name, o, n in ambiguous[:topn]:
        print(f"?{d:<5d} {o:>5d}->{n:<5d} {kext.split('.')[-1]:16s} {name}")

# Machine-readable trailer: a caller must be able to detect that the stripped XNU core was
# left uncovered without parsing the ranked rows.
print(f"XNU_CORE_UNANALYZED={1 if unanalyzed else 0}"
      + (f" ({','.join(unanalyzed)})" if unanalyzed else ""))
if not symbolized:
    # Reported before the XNU-core status: with no symbols on a side there is no fileset to
    # skip, so `unanalyzed` is empty and would otherwise exit 0 on a wholly unanalyzed pair.
    sys.exit(EXIT_NO_TEXT_SYMBOLS)
if unanalyzed:
    sys.exit(EXIT_XNU_CORE_UNANALYZED)

#!/usr/bin/env python3
"""Regression guards for scripts/kernel-func-diff.py extent derivation.

Three overseer source requests (kernel-func-diff-true-function-extents.md,
2026-08-01-kernel-func-diff-true-extent.md, 2026-08-24-kernel-func-diff-xnu-blindspot.md)
reported the same root cause: the tool sized a symbol as the distance to the next symbol
of ANY type, so export stubs, cstrings and inserted neighbours were ranked as patched
functions. These tests pin the fix AND the behaviour that must survive it -- real growth
in a symbolised kext still ranks, and layout-ambiguous rows stay visible instead of being
deleted.

A fourth request (2026-08-31-xnu-core-export-and-anchor-gap-diff.md) reported that not
producing fabricated rows for `com.apple.kernel` left the XNU core with ZERO coverage and
no way for a caller to detect it -- 27 Kernel CVE rows, 7 of them CVSS 9.8 UAF, could
never reach `diffed`. ExportDeltaTests pin the replacement signal (KPI export-set delta
out of the same nm pass, with its sibling family) and the machine-readable
XNU_CORE_UNANALYZED trailer, plus the edges that must NOT produce a lead: an unchanged
export set, and a symbolised kext that must never be reported as export-diffed.

Fixtures drive the script through a stub `nm` on PATH, so they need no kernelcache and
assert on the tool's real stdout contract rather than an internal function.
"""
import importlib.util
import os
import pathlib
import re
import struct
import subprocess
import tempfile
import textwrap
import time
import unittest

SCRIPT = pathlib.Path(__file__).with_name("kernel-func-diff.py")
ROOT = pathlib.Path(__file__).resolve().parent.parent


class KernelcacheInputTests(unittest.TestCase):
    def test_packed_input_uses_verified_decompressed_sibling(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            old = root / "old.kc"
            new = root / "new.kc"
            old.write_bytes(bytes.fromhex("cffaedfe"))
            new.write_bytes(b"packed")
            unpacked = pathlib.Path(str(new) + ".decompressed")
            unpacked.write_bytes(bytes.fromhex("cffaedfe"))
            nm = root / "nm"
            nm.write_text('#!/bin/sh\ncase "$2" in *.decompressed) printf "Symbols for com.apple.filesystems.smbfs:\\n00001000 t _leaf\\n00001040 t _tail\\n" ;; *) printf "Symbols for com.apple.filesystems.smbfs:\\n00001000 t _leaf\\n00001020 t _tail\\n" ;; esac\n')
            nm.chmod(0o755)
            env = dict(os.environ, PATH=f"{root}{os.pathsep}{os.environ.get('PATH', '')}")
            proc = subprocess.run(["python3", str(SCRIPT), str(old), str(new), "10", "leaf"],
                                  capture_output=True, text=True, env=env, timeout=120)
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            self.assertIn("_leaf", proc.stdout)
            self.assertIn("32->64    smbfs            _leaf", proc.stdout)


def run_diff(old_nm: str, new_nm: str, *args: str, expect_rc: int = 0) -> str:
    """Run kernel-func-diff.py with `nm -n <path>` stubbed to the given fixtures.

    expect_rc pins the exit status too: the tool exits EXIT_XNU_CORE_UNANALYZED(2) when a
    stripped fileset could not be export-diffed, so the status is part of the contract.
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        old_path, new_path = tmpdir / "old.kc", tmpdir / "new.kc"
        old_path.write_text(textwrap.dedent(old_nm).lstrip("\n"))
        new_path.write_text(textwrap.dedent(new_nm).lstrip("\n"))
        stub = tmpdir / "nm"
        # `nm -n <kc>`: echo the fixture stored at that path back as nm output.
        stub.write_text('#!/bin/sh\ncat "$2"\n')
        stub.chmod(0o755)
        env = dict(os.environ, PATH=f"{tmpdir}{os.pathsep}{os.environ.get('PATH', '')}")
        proc = subprocess.run(
            ["python3", str(SCRIPT), str(old_path), str(new_path), *args],
            capture_output=True, text=True, env=env, timeout=120,
        )
        assert proc.returncode == expect_rc, (
            f"exit {proc.returncode} != {expect_rc}\nstdout:\n{proc.stdout}"
            f"\nstderr:\n{proc.stderr}"
        )
        return proc.stdout


# A kext whose text symbols are present: _leaf is followed by the same successor in both
# builds and genuinely grows 0x40 -> 0x80. This is the true positive the tool exists for.
GROWN_KEXT_OLD = """
    Symbols for com.apple.filesystems.smbfs:
    fffffe0001000000 t _leaf
    fffffe0001000040 t _successor
    fffffe0001000100 t _tail
"""
GROWN_KEXT_NEW = """
    Symbols for com.apple.filesystems.smbfs:
    fffffe0001000000 t _leaf
    fffffe0001000080 t _successor
    fffffe0001000140 t _tail
"""


class StrippedFilesetTests(unittest.TestCase):
    """com.apple.kernel ships only S/D export stubs; every row it produced was fabricated."""

    KERNEL_STUBS_OLD = """
        Symbols for com.apple.kernel:
        fffffe0009d48f44 S _vm_map_kernel_max_simple_mappable_size
        fffffe000a1cc200 S _thread_get_current_exec_path
        fffffe000a1de00c S _proc_self
        fffffe000a1df390 D _proc_sdk
    """
    KERNEL_STUBS_NEW = """
        Symbols for com.apple.kernel:
        fffffe0009d48f44 S _vm_map_kernel_max_simple_mappable_size
        fffffe000a1cc600 S _thread_get_current_exec_path
        fffffe000a1de40c S _proc_self
        fffffe000a1df790 D _proc_sdk
    """

    def test_export_stub_group_emits_no_rows_and_reports_skipped(self):
        out = run_diff(self.KERNEL_STUBS_OLD, self.KERNEL_STUBS_NEW)
        self.assertIn(
            "# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)", out
        )
        for stub in (
            "_vm_map_kernel_max_simple_mappable_size",
            "_thread_get_current_exec_path",
            "_proc_self",
            "_proc_sdk",
        ):
            self.assertNotIn(stub, out, f"{stub} is an export stub, not a function body")
        self.assertIn("0 GREW", out)

    def test_symbolised_kext_still_ranks_while_stub_group_is_skipped(self):
        """Opposite edge: skipping the stripped entry must not mute the rest of the image."""
        out = run_diff(
            self.KERNEL_STUBS_OLD + GROWN_KEXT_OLD,
            self.KERNEL_STUBS_NEW + GROWN_KEXT_NEW,
        )
        self.assertIn("# SKIPPED com.apple.kernel:", out)
        self.assertIn("_leaf", out)
        self.assertIn("+64", out)
        self.assertIn("1 GREW", out)


class ExportDeltaTests(unittest.TestCase):
    """A stripped fileset still carries its KPI export set; that set is the signal."""

    # Modelled on the measured 25F84 -> 25G72 pair: two accessors appear, one of them an
    # explicit `*_unchecked` sibling, against a pre-existing `_upl_*` family.
    UPL_OLD = """
        Symbols for com.apple.kernel:
        fffffe0009d48f44 S _upl_dirty_page
        fffffe0009d48f4c S _upl_get_size
        fffffe0009d48f54 S _upl_page_present
        fffffe0009d48f5c S _upl_valid_page
        fffffe0009d48f64 S _vm_map_kernel_max_simple_mappable_size
    """
    UPL_NEW = """
        Symbols for com.apple.kernel:
        fffffe0009d48f44 S _upl_dirty_page
        fffffe0009d48f4c S _upl_get_size
        fffffe0009d48f54 S _upl_page_present
        fffffe0009d48f5c S _upl_phys_page
        fffffe0009d48f64 S _upl_phys_page_unchecked
        fffffe0009d48f6c S _upl_valid_page
        fffffe0009d48f74 S _vm_map_kernel_max_simple_mappable_size
    """

    def test_added_exports_are_reported_with_their_sibling_family(self):
        out = run_diff(self.UPL_OLD, self.UPL_NEW)
        self.assertIn("# SKIPPED com.apple.kernel:", out)
        self.assertIn("XNU-CORE EXPORT DELTA com.apple.kernel: old=5 new=7 +2 -0", out)
        self.assertIn("+EXPORT kernel           _upl_phys_page", out)
        self.assertIn("+EXPORT kernel           _upl_phys_page_unchecked", out)
        # Family is derived from the symbol text against the OLD pool, so the pre-existing
        # accessors are the context and the co-added sibling is not self-referential.
        self.assertIn("#   family _upl_:", out)
        self.assertIn("_upl_dirty_page", out)
        self.assertNotIn("_vm_map_kernel_max_simple_mappable_size", out.split("family _upl_")[1])
        self.assertIn("XNU_CORE_UNANALYZED=0", out)

    def test_checked_unchecked_coaddition_emits_typed_bounds_split(self):
        """A co-added bypass sibling is a bounds-check anchor, not two generic exports."""
        out = run_diff(self.UPL_OLD, self.UPL_NEW)
        self.assertIn("XNU_CORE_BOUNDS_CHECK_SPLITS=1", out)
        self.assertIn("anchor_class=bounds-check-split", out)
        self.assertIn("base_sym=_upl_phys_page", out)
        self.assertIn("base_vaddr=0xfffffe0009d48f5c", out)
        self.assertIn("unchecked_sym=_upl_phys_page_unchecked", out)
        self.assertIn("unchecked_vaddr=0xfffffe0009d48f64", out)

    def test_one_sided_unchecked_addition_does_not_emit_bounds_split(self):
        """Opposite edge: both base and bypass must be new in the same build."""
        new = self.UPL_OLD + "    fffffe0009d48f6c S _upl_phys_page_unchecked\n"
        out = run_diff(self.UPL_OLD, new)
        self.assertIn("XNU_CORE_BOUNDS_CHECK_SPLITS=0", out)
        self.assertNotIn("anchor_class=bounds-check-split", out)

    def test_removed_export_is_reported_beside_added(self):
        """A removed export is a different fix shape and must not be silently dropped."""
        out = run_diff(self.UPL_NEW, self.UPL_OLD)
        self.assertIn("XNU-CORE EXPORT DELTA com.apple.kernel: old=7 new=5 +0 -2", out)
        self.assertIn("-EXPORT kernel           _upl_phys_page", out)
        self.assertIn("-EXPORT kernel           _upl_phys_page_unchecked", out)
        self.assertNotIn("+EXPORT", out)
        self.assertIn("XNU_CORE_UNANALYZED=0", out)

    def test_unchanged_export_set_produces_no_lead(self):
        """Must-still-fail edge: a stable KPI surface may not manufacture a row."""
        out = run_diff(self.UPL_OLD, self.UPL_OLD)
        self.assertIn("XNU-CORE EXPORT DELTA com.apple.kernel: old=5 new=5 +0 -0", out)
        self.assertNotIn("+EXPORT", out)
        self.assertNotIn("-EXPORT", out)
        self.assertNotIn("family", out)
        self.assertIn("XNU_CORE_UNANALYZED=0", out)

    def test_fileset_absent_on_one_side_is_unanalyzed_and_exits_nonzero(self):
        """An empty delta from a missing side must not read as 'unchanged'."""
        out = run_diff(GROWN_KEXT_OLD, self.UPL_NEW + GROWN_KEXT_NEW, expect_rc=2)
        self.assertIn("XNU-CORE EXPORT DELTA com.apple.kernel: UNAVAILABLE", out)
        self.assertIn("XNU_CORE_UNANALYZED=1 (com.apple.kernel)", out)
        # The rest of the image is still reported -- the hole is scoped, not fatal.
        self.assertIn("_leaf", out)
        self.assertIn("1 GREW", out)

    def test_symbolised_kext_is_never_reported_as_export_diffed(self):
        """Opposite edge: only stripped filesets get the export section."""
        out = run_diff(GROWN_KEXT_OLD, GROWN_KEXT_NEW)
        self.assertNotIn("EXPORT DELTA", out)
        self.assertNotIn("+EXPORT", out)
        self.assertIn("XNU_CORE_UNANALYZED=0", out)
        self.assertIn("1 GREW", out)


class SymbolTypeTests(unittest.TestCase):
    def test_cstring_and_data_symbols_are_neither_sized_nor_boundaries(self):
        """`_.str.115` / `___func__.*` (type s/S) ranked above real code before this fix."""
        old = """
            Symbols for com.apple.iokit.IO80211Family:
            fffffe0002000000 t _real_func
            fffffe0002000040 t _next_func
            fffffe0002900000 s _.str.115
            fffffe000290002a s ___func__._ZN15IO80211AWDLPeer25incrementExitProModeCountE
            fffffe0002901000 S _some_export
        """
        new = """
            Symbols for com.apple.iokit.IO80211Family:
            fffffe0002000000 t _real_func
            fffffe0002000080 t _next_func
            fffffe0002900000 s _.str.115
            fffffe00029002ab s ___func__._ZN15IO80211AWDLPeer25incrementExitProModeCountE
            fffffe0002902000 S _some_export
        """
        out = run_diff(old, new)
        self.assertNotIn("_.str.115", out)
        self.assertNotIn("___func__.", out)
        self.assertNotIn("_some_export", out)
        # The real text function between two text symbols still ranks.
        self.assertIn("_real_func", out)
        self.assertIn("1 GREW", out)

    def test_data_symbol_between_text_symbols_does_not_truncate_the_extent(self):
        """A data symbol landing inside the text range must not become the function end."""
        old = """
            Symbols for com.apple.filesystems.smbfs:
            fffffe0001000000 t _leaf
            fffffe0001000010 d _leaf_local_table
            fffffe0001000040 t _successor
            fffffe0001000100 t _tail
        """
        out = run_diff(old, GROWN_KEXT_NEW)
        # 0x40 (to _successor), not 0x10 (to the data symbol) -> +64, not +112.
        self.assertIn("+64", out)
        self.assertIn("   64->128", out)


class SuccessorIdentityTests(unittest.TestCase):
    def test_inserted_adjacent_symbol_is_layout_ambiguous_not_confident_growth(self):
        """An unchanged function whose neighbour moved must not rank as a guard candidate."""
        new_with_insert = """
            Symbols for com.apple.filesystems.smbfs:
            fffffe0001000000 t _leaf
            fffffe0001000080 t _inserted_helper
            fffffe00010000c0 t _successor
            fffffe0001000180 t _tail
        """
        out = run_diff(GROWN_KEXT_OLD, new_with_insert)
        self.assertIn("0 GREW", out)
        self.assertIn("LAYOUT-AMBIGUOUS", out)
        # Still printed: a real patch that also added a helper must stay visible (recall).
        self.assertIn("?64", out)
        self.assertIn("_leaf", out)

    def test_unchanged_function_is_not_ranked_at_all(self):
        """Must-still-fail edge: identical layout produces neither section."""
        out = run_diff(GROWN_KEXT_OLD, GROWN_KEXT_OLD)
        self.assertIn("0 GREW", out)
        self.assertNotIn("LAYOUT-AMBIGUOUS", out)
        self.assertNotIn("_leaf", out)


class AliasTests(unittest.TestCase):
    def test_aliases_at_one_address_share_the_extent(self):
        """Previously last-name-wins gave co-located aliases size 0 and dropped them."""
        old = """
            Symbols for com.apple.filesystems.smbfs:
            fffffe0001000000 t _alias_b
            fffffe0001000000 t _alias_a
            fffffe0001000040 t _successor
            fffffe0001000100 t _tail
        """
        new = """
            Symbols for com.apple.filesystems.smbfs:
            fffffe0001000000 t _alias_b
            fffffe0001000000 t _alias_a
            fffffe0001000080 t _successor
            fffffe0001000140 t _tail
        """
        out = run_diff(old, new)
        self.assertIn("2 GREW", out)
        self.assertIn("_alias_a", out)
        self.assertIn("_alias_b", out)

    def test_successor_gaining_an_alias_is_layout_ambiguous(self):
        """The boundary changed identity, so the delta is not evidence about _leaf."""
        new = """
            Symbols for com.apple.filesystems.smbfs:
            fffffe0001000000 t _leaf
            fffffe0001000080 t _successor
            fffffe0001000080 t _successor_alias
            fffffe0001000140 t _tail
        """
        out = run_diff(GROWN_KEXT_OLD, new)
        self.assertIn("0 GREW", out)
        self.assertIn("LAYOUT-AMBIGUOUS", out)


class SymbolizationCoverageTests(unittest.TestCase):
    """A stripped image must not be reportable as an analyzed one.

    Measured defect (2026-09-02): every shipped iOS/iPadOS kernelcache is fully stripped,
    so `nm -n` returns fileset headers and zero symbol rows. The tool then diffed two empty
    sets and printed `# old=0 new=0 common text funcs` plus `XNU_CORE_UNANALYZED=0` at exit
    0, which `runner/pipeline-metrics.mjs` counted as a completed kernel diff -- the guard
    read `kernel_diffed_pairs 4/4 ok` over four artifacts containing no analysis at all.
    """

    # nm on a stripped fileset kernelcache: entry headers, no symbol rows.
    STRIPPED = """
        Symbols for com.apple.kernel:
        Symbols for com.apple.filesystems.smbfs:
        Symbols for com.apple.iokit.IOHIDFamily:
    """

    def test_unsymbolized_pair_reports_zero_coverage_and_fails(self):
        out = run_diff(self.STRIPPED, self.STRIPPED, expect_rc=3)
        self.assertIn("KERNEL_FUNC_DIFF_SYMBOLIZED=0", out)
        self.assertIn("old_symbol_filesets=0 new_symbol_filesets=0", out)
        self.assertIn("old_text_funcs=0 new_text_funcs=0", out)

    def test_one_sided_strip_is_also_unsymbolized(self):
        """A pair is only analyzable when BOTH sides carry symbols."""
        out = run_diff(GROWN_KEXT_OLD, self.STRIPPED, expect_rc=3)
        self.assertIn("KERNEL_FUNC_DIFF_SYMBOLIZED=0", out)

    def test_symbolized_pair_reports_positive_coverage(self):
        """Opposite edge: a real symbolized diff must still pass with the trailer set."""
        out = run_diff(GROWN_KEXT_OLD, GROWN_KEXT_NEW)
        self.assertIn("KERNEL_FUNC_DIFF_SYMBOLIZED=1", out)
        self.assertIn("old_symbol_filesets=1 new_symbol_filesets=1", out)
        self.assertIn("1 GREW", out)

    def test_export_stub_only_image_is_symbolized(self):
        """Opposite edge: export stubs ARE symbols. A macOS kernelcache whose XNU core has
        only `S` stubs is diffable via the export-set delta and must not be excused as an
        unanalyzable input."""
        out = run_diff(
            StrippedFilesetTests.KERNEL_STUBS_OLD,
            StrippedFilesetTests.KERNEL_STUBS_NEW,
        )
        self.assertIn("KERNEL_FUNC_DIFF_SYMBOLIZED=1", out)


class FilterTests(unittest.TestCase):
    def test_name_filter_still_applies_to_text_rows(self):
        out = run_diff(GROWN_KEXT_OLD, GROWN_KEXT_NEW, "40", "nomatchxyz")
        self.assertIn("0 GREW", out)
        self.assertIn("matching /nomatchxyz/", out)
        out = run_diff(GROWN_KEXT_OLD, GROWN_KEXT_NEW, "40", "leaf")
        self.assertIn("1 GREW", out)
        self.assertIn("_leaf", out)


class XNUCallSequenceTests(unittest.TestCase):
    OLD = pathlib.Path("work/variant-kernel/25F84/25F84__MacOS/kernelcache.release.VirtualMac2,1")
    NEW = pathlib.Path("work/variant-kernel/25G72/kernelcache.release.vma2")

    STRIPPED = pathlib.Path(
        "work/variant-kernel-ios/23F84/23F84__iPhone17,1/kernelcache.release.iPhone17,1")

    def run_callseq(self, old, new, expect_rc=0):
        proc = subprocess.run(
            ["python3", str(SCRIPT), "--xnu-callseq", str(old), str(new)],
            capture_output=True, text=True, timeout=180,
        )
        self.assertEqual(proc.returncode, expect_rc, proc.stderr)
        return proc.stdout

    def test_stripped_image_reports_no_anchors_instead_of_zero_changed_regions(self):
        """`REGIONS_CHANGED=0` on an anchorless image is indistinguishable from `compared,
        nothing moved`, which is how the iOS pairs were certified. It must not be printed."""
        if not self.STRIPPED.exists():
            self.skipTest("stripped iOS kernelcache is not staged")
        out = self.run_callseq(self.STRIPPED, self.STRIPPED, expect_rc=3)
        self.assertIn("XNU_CORE_CALLSEQ_SYMBOLIZED=0", out)
        self.assertNotIn("XNU_CORE_CALLSEQ_REGIONS_CHANGED=", out)

    def test_measured_xnu_call_sequence_delta(self):
        if not self.OLD.exists() or not self.NEW.exists():
            self.skipTest("measured kernelcache pair is not staged")
        out = self.run_callseq(self.OLD, self.NEW)
        self.assertGreater(int(re.search(r"XNU_CORE_CALLSEQ_REGIONS_CHANGED=(\d+)", out).group(1)), 0)
        self.assertRegex(out, r"region=_vm_map_create\+static6\b[\s\S]*old_vaddr=0x")
        self.assertRegex(out, r"region=_task_is_driver\+static4\b[\s\S]*del=.*_thread_call_cancel_wait")
        self.assertRegex(out, r"region=_cluster_zero\b[\s\S]*ins=.*_upl_phys_page")

    def test_identical_xnu_image_has_no_changed_regions(self):
        if not self.NEW.exists():
            self.skipTest("measured kernelcache is not staged")
        out = self.run_callseq(self.NEW, self.NEW)
        self.assertIn("XNU_CORE_CALLSEQ_SYMBOLIZED=1", out)
        self.assertIn("XNU_CORE_CALLSEQ_REGIONS_CHANGED=0", out)
        self.assertNotIn("region=", out)


class TextSymbolDeltaTests(unittest.TestCase):
    def load(self):
        # The script runs its CLI at module level; load only the definitions above it.
        src = SCRIPT.read_text()
        head = src.split("old_kc, new_kc = ", 1)[0]
        mod = type(os)("kfd")
        mod.__file__ = str(SCRIPT)
        exec(compile(head, str(SCRIPT), "exec"), mod.__dict__)
        return mod

    def run_channel(self, old, new):
        import io, contextlib
        mod = self.load()
        mod.xnu_core_anchor_regions = lambda path, kext: old if path == "o" else new
        result = mod.xnu_core_function_channel("o", "n", "com.apple.security.sandbox")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            mod.emit_xnu_core_function_channel("com.apple.security.sandbox", result)
        return buf.getvalue()

    def test_removed_and_added_symbols_are_emitted(self):
        row = lambda: (64, (64,), "")
        out = self.run_channel({"_keep": row(), "_macl_prepare_swap": row()},
                               {"_keep": row(), "_hook_vnode_notify_will_rename_swap": row()})
        self.assertRegex(out, r"(?m)^-FUNC +sandbox +_macl_prepare_swap$")
        self.assertRegex(out, r"(?m)^\+FUNC +sandbox +_hook_vnode_notify_will_rename_swap$")
        self.assertIn("XNU_CORE_TEXT_SYMBOL_REMOVED=1", out)

    def test_identical_symbol_sets_emit_no_func_rows(self):
        row = (64, (64,), "")
        out = self.run_channel({"_keep": row}, {"_keep": row})
        self.assertNotRegex(out, r"(?m)^[+-]FUNC ")
        self.assertIn("XNU_CORE_TEXT_SYMBOL_REMOVED=0", out)


class XNURegionGrowthTests(unittest.TestCase):
    """CVE-2026-64700 (Kernel UAF, CVSS 9.8) added an inline `casa`/`casl` process lock
    around `p_textvp` in `_proc_getexecutablevnode`, growing the leaf 76 -> 304 bytes on
    25F84 -> 25G72. Every XNU lane dropped it: the patch adds no export (export-delta lane
    silent), all four new `bl` targets are unexported so the resolvable call sequence is
    unchanged (REGIONS_CHANGED silent), and `nm` types XNU-core exports `S` so nm_extents()
    drops the fileset as stripped. These tests pin the channel that reports it."""

    OLD = pathlib.Path("work/variant-kernel/25F84/25F84__MacOS/kernelcache.release.Mac17,2_3_4")
    NEW = pathlib.Path("work/variant-kernel/25G72/kernelcache.release.mac17g")

    def run_callseq(self, old, new):
        proc = subprocess.run(
            ["python3", str(SCRIPT), "--xnu-callseq", str(old), str(new)],
            capture_output=True, text=True, timeout=600,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout

    def test_measured_inline_guard_growth_is_reported(self):
        if not self.OLD.exists() or not self.NEW.exists():
            self.skipTest("measured 25F84/25G72 kernelcache pair is not staged")
        out = self.run_callseq(self.OLD, self.NEW)
        # The counters a consumer reads to tell kernel-level coverage from export-only.
        self.assertGreaterEqual(int(re.search(r"XNU_CORE_REGION_GREW_TIGHT=(\d+)", out).group(1)), 2)
        # The CVE leaf and its sibling, in the existing GREW row format so
        # variant-kernel-diff.py's GREW_ROW_RE parses them with no change.
        self.assertRegex(out, r"(?m)^\+228\s+76->304\s+kernel\s+_proc_getexecutablevnode$")
        self.assertRegex(out, r"(?m)^\+180\s+76->256\s+kernel\s+_proc_getexecutablevnode_noblock$")
        # Unexported-callee channel: the resolvable sequence matched, the call graph did not.
        self.assertRegex(
            out,
            r"(?m)^unresolved_delta region=_proc_getexecutablevnode"
            r" unresolved_calls_old=0 unresolved_calls_new=5$")

    def test_layout_artefact_is_demoted_not_ranked_as_a_body(self):
        """`_upl_dirty_page` gains +98096 purely because 25G72 added `_upl_phys_page` /
        `_upl_phys_page_unchecked` between it and the next common anchor. Ranking it as a
        body would bury the real 228-byte leaf under a 98KB artefact."""
        if not self.OLD.exists() or not self.NEW.exists():
            self.skipTest("measured 25F84/25G72 kernelcache pair is not staged")
        out = self.run_callseq(self.OLD, self.NEW)
        self.assertIn("XNU_CORE_REGION_GREW_AMBIGUOUS=1", out)
        self.assertRegex(out, r"(?m)^\?98096\s+56->98152\s+kernel\s+_upl_dirty_page$")
        # Must-still-fail edge: it may not appear as a confident `+` growth row.
        self.assertNotRegex(out, r"(?m)^\+\d+\s+56->98152\s+kernel\s+_upl_dirty_page$")

    def test_identical_image_emits_no_growth_rows(self):
        """Opposite edge: the growth channel must not manufacture rows from a no-op pair."""
        if not self.NEW.exists():
            self.skipTest("measured kernelcache is not staged")
        out = self.run_callseq(self.NEW, self.NEW)
        self.assertIn("XNU_CORE_REGION_GREW=0", out)
        self.assertIn("XNU_CORE_REGION_GREW_TIGHT=0", out)
        self.assertIn("XNU_CORE_REGION_GREW_AMBIGUOUS=0", out)
        self.assertIn("XNU_CORE_UNRESOLVED_DELTA_REGIONS=0", out)
        self.assertNotIn("LAYOUT-AMBIGUOUS", out)
        self.assertNotIn("unresolved_delta ", out)

    def test_wide_growth_and_truncation_are_visible_on_measured_pair(self):
        old = pathlib.Path("work/variant-kernel/25F84/25F84__MacOS/kernelcache.release.VirtualMac2,1")
        new = pathlib.Path("work/variant-kernel/25G72/kernelcache.release.vma2")
        if not old.exists() or not new.exists():
            self.skipTest("measured VirtualMac2,1/vma2 pair is not staged")
        out = self.run_callseq(old, new)
        self.assertIn("XNU_CORE_REGION_GREW_WIDE=52", out)
        self.assertIn("XNU_CORE_REGION_GREW_WIDE_TRUNCATED=27", out)
        self.assertIn("XNU_CORE_UNRESOLVED_DELTA_TRUNCATED=12", out)
        self.assertRegex(out, r"(?m)^wide_growth \+160\s+5496->5656\s+kernel\s+__ZNK9IOService11GetProviderEv$")


# --- Minimal LC_FILESET_ENTRY Mach-O builder -------------------------------------------
# The XNU-core function channel reads the IMAGE, not nm output, so its edges cannot be
# driven by the text fixtures above. These build the smallest fileset entry that carries
# the two properties the channel depends on: symbols that nm types `S` but whose nlist
# `n_sect` names (__TEXT_EXEC,__text), and an LC_FUNCTION_STARTS table.
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_FUNCTION_STARTS = 0x26
LC_FILESET_ENTRY = 0x80000035
MH_MAGIC_64 = 0xFEEDFACF


def _uleb(value):
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def build_fileset_kernelcache(path, anchors, starts, text_addr, text_size,
                              emit_function_starts=True, kext="com.apple.kernel",
                              instructions=None):
    """Write a fileset kernelcache whose single entry is `kext`.

    anchors: {vaddr: [symbol names]} placed in (__TEXT_EXEC,__text), n_sect=1.
    starts:  absolute function-start vaddrs, encoded as ULEB deltas from __TEXT vmaddr.
    """
    text_seg_vmaddr = 0x1000
    entry_off = 0x4000
    # Inner load commands are laid out first so their sizes are known before the header.
    name = kext.encode() + b"\0"
    fileset_cmdsize = (32 + len(name) + 7) & ~7
    outer = bytearray(struct.pack("<IiiIIII I", MH_MAGIC_64, 0x0100000C, 0, 0x0C,
                                  1, fileset_cmdsize, 0, 0))
    # entry_id is a byte offset FROM THE START OF THE LOAD COMMAND to the name, which sits
    # immediately after the fixed 32-byte fileset_entry_command.
    fileset = bytearray(struct.pack("<IIQQII", LC_FILESET_ENTRY, fileset_cmdsize,
                                    text_seg_vmaddr, entry_off, 32, 0))
    fileset += name
    fileset += b"\0" * (fileset_cmdsize - len(fileset))
    outer += fileset

    symbols = sorted((addr, n) for addr, names in anchors.items() for n in names)
    strtab = bytearray(b"\0")
    nlists = bytearray()
    strx = {}
    for _addr, sym in symbols:
        strx[sym] = len(strtab)
        strtab += sym.encode() + b"\0"
    sym_off = 0x8000
    str_off = 0x9000
    starts_off = 0xA000
    for addr, sym in symbols:
        # n_type = N_SECT(0x0E) | N_EXT(0x01); n_sect = 1 == (__TEXT_EXEC,__text).
        nlists += struct.pack("<IBBHQ", strx[sym], 0x0F, 1, 0, addr)

    segs = bytearray()
    segs += struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72, b"__TEXT",
                        text_seg_vmaddr, 0x1000, 0, 0x1000, 7, 5, 0, 0)
    seg = struct.pack("<II16sQQQQiiII", LC_SEGMENT_64, 72 + 80, b"__TEXT_EXEC",
                      text_addr, text_size, 0x2000, text_size, 7, 5, 1, 0)
    section = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT_EXEC", text_addr,
                          text_size, 0x2000, 2, 0, 0, 0x80000400, 0, 0, 0)
    segs += seg + section
    segs += struct.pack("<IIIIII", LC_SYMTAB, 24, sym_off, len(symbols), str_off, len(strtab))
    ncmds = 3
    if emit_function_starts:
        starts_blob = bytearray()
        previous = text_seg_vmaddr
        for addr in starts:
            starts_blob += _uleb(addr - previous)
            previous = addr
        starts_blob += b"\0"
        segs += struct.pack("<IIII", LC_FUNCTION_STARTS, 16, starts_off, len(starts_blob))
        ncmds += 1
    else:
        starts_blob = b""
    inner = bytearray(struct.pack("<IiiIIII I", MH_MAGIC_64, 0x0100000C, 0, 0x0C,
                                  ncmds, len(segs), 0, 0))
    inner += segs

    blob = bytearray(b"\0" * 0xB000)
    blob[0:len(outer)] = outer
    blob[entry_off:entry_off + len(inner)] = inner
    for address, word in (instructions or {}).items():
        struct.pack_into("<I", blob, 0x2000 + address - text_addr, word)
    blob[sym_off:sym_off + len(nlists)] = nlists
    blob[str_off:str_off + len(strtab)] = strtab
    if starts_blob:
        blob[starts_off:starts_off + len(starts_blob)] = starts_blob
    pathlib.Path(path).write_bytes(bytes(blob))


def run_diff_images(old_image, new_image, old_nm, new_nm, *args, expect_rc=0):
    """Run the differ over REAL fileset images while nm output stays fixture-driven.

    The stub reads `<kc>.nm` so `nm -n` can be pinned independently of the binary, which is
    exactly the falsified state this channel exists for: nm says `S` (stripped), the image
    says (__TEXT_EXEC,__text).
    """
    with tempfile.TemporaryDirectory() as tmp:
        tmpdir = pathlib.Path(tmp)
        stub = tmpdir / "nm"
        stub.write_text('#!/bin/sh\ncat "$2.nm"\n')
        stub.chmod(0o755)
        pathlib.Path(str(old_image) + ".nm").write_text(textwrap.dedent(old_nm).lstrip("\n"))
        pathlib.Path(str(new_image) + ".nm").write_text(textwrap.dedent(new_nm).lstrip("\n"))
        env = dict(os.environ, PATH=f"{tmpdir}{os.pathsep}{os.environ.get('PATH', '')}")
        proc = subprocess.run(
            ["python3", str(SCRIPT), str(old_image), str(new_image), *args],
            capture_output=True, text=True, env=env, timeout=180)
        assert proc.returncode == expect_rc, (
            f"exit {proc.returncode} != {expect_rc}\nstdout:\n{proc.stdout}"
            f"\nstderr:\n{proc.stderr}")
        return proc.stdout


class XNUCoreFunctionChannelTests(unittest.TestCase):
    """`nm` types every com.apple.kernel fileset symbol `S`, so the differ printed
    `SKIPPED com.apple.kernel` and the XNU core reached every consumer with ZERO function
    rows. Two published Kernel CVEs were lost to that line -- CVE-2026-28982 (26.6) and
    CVE-2026-65359 (27.0, `target_images=["com.apple.kernel"]`, OOB read / kernel-memory
    read) -- while the discriminating data was in the image the whole time: section-typed
    symbols and LC_FUNCTION_STARTS. These tests pin the channel and both of its edges."""

    KERNEL_STUB_NM = """
        Symbols for com.apple.kernel:
        0000000000002000 S _anchor_a
        0000000000002100 S _anchor_b
    """

    def test_symbolized_fileset_filters_bti_padding(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            kext = "com.apple.filesystems.smbfs"
            build_fileset_kernelcache(old, {0x2000: ["_a"], 0x2100: ["_b"]},
                                     [0x2000, 0x2080, 0x2100, 0x2180], 0x2000, 0x200,
                                     kext=kext)
            build_fileset_kernelcache(new, {0x2000: ["_a"], 0x2108: ["_b"]},
                                     [0x2000, 0x2084, 0x2108, 0x218C], 0x2000, 0x210,
                                     kext=kext)
            old_nm = "Symbols for %s:\n0000000000002000 t _a\n0000000000002100 t _b\n0000000000002200 t _tail\n" % kext
            new_nm = "Symbols for %s:\n0000000000002000 t _a\n0000000000002108 t _b\n0000000000002210 t _tail\n" % kext
            out = run_diff_images(old, new, old_nm, new_nm)
        self.assertIn("XNU_CORE_FUNC_ANALYZED=1 kext=" + kext, out)
        self.assertIn("XNU_CORE_FUNC_BTI_NOISE=2", out)
        self.assertNotRegex(out, r"(?m)^\+\d+\s+\d+->\d+\s+smbfs\s+_a")

    def test_symbolized_fileset_without_function_starts_keeps_nm_growth(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            kext = "com.apple.filesystems.smbfs"
            build_fileset_kernelcache(old, {0x2000: ["_a"], 0x2100: ["_b"]},
                                     [0x2000, 0x2100], 0x2000, 0x200,
                                     emit_function_starts=False, kext=kext)
            build_fileset_kernelcache(new, {0x2000: ["_a"], 0x2140: ["_b"]},
                                     [0x2000, 0x2140], 0x2000, 0x240,
                                     emit_function_starts=False, kext=kext)
            old_nm = "Symbols for %s:\n0000000000002000 t _a\n0000000000002100 t _b\n0000000000002200 t _tail\n" % kext
            new_nm = "Symbols for %s:\n0000000000002000 t _a\n0000000000002140 t _b\n0000000000002240 t _tail\n" % kext
            out = run_diff_images(old, new, old_nm, new_nm)
        self.assertIn("1 GREW", out)
        self.assertRegex(out, r"(?m)^\+64\s+256->320\s+smbfs\s+_a$")
        self.assertNotIn("XNU_CORE_FUNC_ANALYZED=1 kext=" + kext, out)

    @staticmethod
    def bl(pc, target):
        return 0x94000000 | (((target - pc) // 4) & 0x03FFFFFF)

    def test_xnu_guard_channel_splits_write_read_and_shrank(self):
        """Inline compare+branch guards with no call delta must not vanish.

        The first region grows and gains a store, so it is write-shaped. The second grows
        without a store, so it is read-shaped. The third shrinks into the separate shrank
        pool rather than inflating the main candidate count.
        """
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(
                old,
                {0x2000: ["_write_guard"], 0x2050: ["_read_guard"],
                 0x20A0: ["_read_shrank"], 0x20F0: ["_tail"]},
                [0x2000, 0x2050, 0x20A0, 0x20F0], 0x2000, 0x120)
            build_fileset_kernelcache(
                new,
                {0x2000: ["_write_guard"], 0x2060: ["_read_guard"],
                 0x20C0: ["_read_shrank"], 0x20F0: ["_tail"]},
                [0x2000, 0x2060, 0x20C0, 0x20F0], 0x2000, 0x120,
                instructions={
                    0x2000: 0xEB01001F,  # cmp x0, x1
                    0x2004: 0x54000041,  # b.ne +8
                    0x2008: 0xF9000062,  # str x2, [x3]
                    0x2060: 0xEB01001F,  # cmp x0, x1
                    0x2064: 0x54000041,  # b.ne +8
                    0x20C0: 0xEB01001F,  # cmp x0, x1
                    0x20C4: 0x54000041,  # b.ne +8
                })
            proc = subprocess.run(
                ["python3", str(SCRIPT), "--xnu-guard", str(old), str(new)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        self.assertIn("XNU_CORE_GUARD_CANDIDATES=2", out)
        self.assertIn("XNU_CORE_GUARD_CALLSEQ_BLIND=2", out)
        self.assertIn("XNU_CORE_GUARD_BODY_CHANGED=2", out)
        self.assertIn("XNU_CORE_GUARD_WRITE_CLASS=1", out)
        self.assertIn("XNU_CORE_GUARD_READ_CLASS=1", out)
        self.assertIn("XNU_CORE_GUARD_STORE_REMOVED=0", out)
        self.assertIn("XNU_CORE_GUARD_SHRANK_CANDIDATES=1", out)
        self.assertIn("XNU_CORE_GUARD_SHRANK_CALLSEQ_BLIND=1", out)
        self.assertRegex(out, r"guard_write \+16\s+80->96\s+kernel\s+_write_guard\b")
        self.assertRegex(out, r"guard_read \+16\s+80->96\s+kernel\s+_read_guard\b")
        self.assertRegex(out, r"guard_shrank -32\s+80->48\s+kernel\s+_read_shrank\b")

    def test_branchless_csel_clamp_is_a_guard_but_bare_csel_is_not(self):
        """A branchless `cmp;csel` bounds clamp (cond delta 0) must be recovered.

        The canonical `mov #CAP; cmp val,#CAP; csel val,val,#CAP,lt` min() clamp inserts a
        compare and a conditional SELECT but no conditional branch. Gating the guard signal on
        the cond (branch) delta alone dropped every such clamp, including the shipped
        `np->n_fhsize` clamp in _nfs3_{get,set,un}lock_rpc. The first region adds cmp+csel+str
        and must now rank as a write-shaped guard. The opposite edge: a region that adds a csel
        with NO new compare is a benign conditional move, not a bounds guard, and must stay out
        because the compare conjunction still gates it.
        """
        cmp_x0_x1 = 0xEB01001F
        csel_x0_x0_x1_lt = 0x9A81B000
        str_x2_x3 = 0xF9000062
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(
                old,
                {0x2000: ["_branchless_clamp"], 0x2050: ["_benign_csel"],
                 0x20A0: ["_tail"]},
                [0x2000, 0x2050, 0x20A0], 0x2000, 0x120)
            build_fileset_kernelcache(
                new,
                {0x2000: ["_branchless_clamp"], 0x2060: ["_benign_csel"],
                 0x20C0: ["_tail"]},
                [0x2000, 0x2060, 0x20C0], 0x2000, 0x120,
                instructions={
                    0x2000: cmp_x0_x1,
                    0x2004: csel_x0_x0_x1_lt,
                    0x2008: str_x2_x3,
                    0x2060: csel_x0_x0_x1_lt,  # bare csel, no new compare
                })
            proc = subprocess.run(
                ["python3", str(SCRIPT), "--xnu-guard", str(old), str(new)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        self.assertIn("XNU_CORE_GUARD_CANDIDATES=1", out)
        self.assertIn("XNU_CORE_GUARD_WRITE_CLASS=1", out)
        self.assertIn("XNU_CORE_GUARD_READ_CLASS=0", out)
        self.assertRegex(
            out,
            r"guard_write \+16\s+80->96\s+kernel\s+_branchless_clamp"
            r" cond\+0 cmp\+1 ccmp\+0 csel\+1 store\+1")
        # The bare-csel region grew, so it shows in the size-growth channel, but it must never
        # be promoted to a GUARD row: a conditional select with no new compare is not a clamp.
        self.assertNotRegex(out, r"guard_\w+ .*_benign_csel")

    def test_auth_insertion_uses_call_count_and_keeps_non_auth_edge_zero(self):
        """A repeated existing gate is a gain even when its symbol is not newly introduced.

        The copyout composition must select that region, while an unrelated changed region
        must remain authcheck_hit=false and outside both semantic counters.
        """
        anchors = {
            0x2000: ["_guarded_copy"],
            0x2100: ["_non_auth_change"],
            0x2200: ["_IOTaskHasEntitlement"],
            0x2300: ["_copyout"],
            0x2400: ["_ordinary_helper"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(
                old, anchors, sorted(anchors), 0x2000, 0x500,
                instructions={
                    0x2000: self.bl(0x2000, 0x2200),
                    0x2004: self.bl(0x2004, 0x2300),
                    0x2100: self.bl(0x2100, 0x2400),
                })
            build_fileset_kernelcache(
                new, anchors, sorted(anchors), 0x2000, 0x500,
                instructions={
                    0x2000: self.bl(0x2000, 0x2200),
                    0x2004: self.bl(0x2004, 0x2200),
                    0x2008: self.bl(0x2008, 0x2300),
                    0x2100: self.bl(0x2100, 0x2400),
                    0x2104: self.bl(0x2104, 0x2400),
                })
            proc = subprocess.run(
                ["python3", str(SCRIPT), "--xnu-callseq", str(old), str(new)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        self.assertRegex(
            out,
            r"region=_guarded_copy[\s\S]*authcheck_hit=true"
            r"[\s\S]*auth_gained=_IOTaskHasEntitlement")
        self.assertRegex(out, r"region=_non_auth_change[\s\S]*authcheck_hit=false")
        self.assertIn("XNU_CORE_AUTH_CHECK_INSERTION_REGIONS=1", out)
        self.assertIn("XNU_CORE_SENSITIVE_DATA_ACCESS_REGIONS=1", out)
        self.assertIn("XNU_CORE_CAPABILITY_GATE_REGIONS=1", out)

    def test_usercopy_redaction_channel_selects_new_copy_sink(self):
        """An information-disclosure fix adds a user-copy sink on one side only.

        The symmetric difference of inserted/deleted callees must select the region
        that gains _copyout, while a region whose _copyout call is unchanged must not
        fire. Size-delta sign is irrelevant: the CVE-2026-43754 leaf shrank.
        """
        anchors = {
            0x2000: ["_vfs_attr_pack"],
            0x2100: ["_copyout"],
            0x2200: ["_helper"],
            0x2300: ["_unchanged_copy"],
            0x2400: ["_ordinary_helper"],
            0x2500: ["_tail"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(
                old, anchors, sorted(anchors), 0x2000, 0x600,
                instructions={
                    0x2000: self.bl(0x2000, 0x2200),   # _vfs_attr_pack calls _helper
                    0x2300: self.bl(0x2300, 0x2100),   # _unchanged_copy calls _copyout
                    0x2304: self.bl(0x2304, 0x2200),   # and _helper
                })
            build_fileset_kernelcache(
                new, anchors, sorted(anchors), 0x2000, 0x600,
                instructions={
                    0x2000: self.bl(0x2000, 0x2100),   # _vfs_attr_pack now calls _copyout
                    0x2004: self.bl(0x2004, 0x2200),
                    0x2300: self.bl(0x2300, 0x2100),   # _unchanged_copy still calls _copyout
                    0x2304: self.bl(0x2304, 0x2400),   # but _helper -> _ordinary_helper
                })
            proc = subprocess.run(
                ["python3", str(SCRIPT), "--xnu-callseq", str(old), str(new)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        self.assertIn("XNU_CORE_USERCOPY_ANCHORS=1", out)
        self.assertRegex(
            out,
            r"region=_vfs_attr_pack[\s\S]*?usercopy_hit=true"
            r"[\s\S]*?usercopy_delta=_copyout")
        self.assertRegex(
            out,
            r"region=_unchanged_copy[\s\S]*?usercopy_hit=false")
        self.assertIn("usercopy_redaction region=_vfs_attr_pack usercopy_delta=_copyout", out)

    def test_auth_in_unnamed_static_does_not_credit_named_trampoline(self):
        anchors = {0x2000: ["_named"], 0x2100: ["_IOTaskHasEntitlement"],
                   0x2200: ["_tail"]}
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            starts = [0x2000, 0x2080, 0x2100, 0x2200]
            build_fileset_kernelcache(old, anchors, starts, 0x2000, 0x300)
            build_fileset_kernelcache(new, anchors, starts, 0x2000, 0x300,
                                     instructions={0x2080: self.bl(0x2080, 0x2100)})
            proc = subprocess.run(["python3", str(SCRIPT), "--xnu-callseq",
                                   str(old), str(new)], capture_output=True,
                                  text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        self.assertNotIn("auth_insertion region=_named auth_gained=", out)
        self.assertIn("region=_named+static1", out)
        self.assertIn("region_ambiguous=true", out)
        self.assertNotIn("auth_insertion region=_named+static1", out)
        self.assertIn("new_vaddr=0x2080", out)

    def test_added_static_does_not_create_ranked_auth_insertion(self):
        anchors = {0x2000: ["_named"], 0x2100: ["_IOTaskHasEntitlement"],
                   0x2200: ["_tail"]}
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(old, anchors, [0x2000, 0x2100, 0x2200],
                                     0x2000, 0x300)
            build_fileset_kernelcache(new, anchors, [0x2000, 0x2080, 0x2100, 0x2200],
                                     0x2000, 0x300,
                                     instructions={0x2080: self.bl(0x2080, 0x2100)})
            proc = subprocess.run(["python3", str(SCRIPT), "--xnu-callseq",
                                   str(old), str(new)], capture_output=True,
                                  text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        self.assertIn("region=_named+static1", out)
        self.assertIn("region_ambiguous=true", out)
        self.assertIn("XNU_CORE_AUTH_CHECK_INSERTION_REGIONS=0", out)

    def test_lifetime_free_deletion_ranks_above_retain_release_churn(self):
        """A double-free / UAF remedy deletes a kfree/zfree; that region must rise
        into the aggregated, ranked lifetime channel with free_delta=true and sort
        above a region that only churns retain/release (free_delta=false). This is
        the CVE-2026-84558 fix shape that was previously invisible in triage."""
        anchors = {
            0x2000: ["_double_free_fix"],
            0x2100: ["_arc_churn"],
            0x2200: ["_zfree"],
            0x2300: ["_os_ref_retain"],
            0x2400: ["_ordinary_helper"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(
                old, anchors, sorted(anchors), 0x2000, 0x500,
                instructions={
                    0x2000: self.bl(0x2000, 0x2200),   # calls _zfree
                    0x2100: self.bl(0x2100, 0x2400),   # calls _ordinary_helper
                })
            build_fileset_kernelcache(
                new, anchors, sorted(anchors), 0x2000, 0x500,
                instructions={
                    0x2000: self.bl(0x2000, 0x2400),   # _zfree deleted (double-free fix)
                    0x2100: self.bl(0x2100, 0x2300),   # gains _os_ref_retain (ARC churn)
                })
            proc = subprocess.run(
                ["python3", str(SCRIPT), "--xnu-callseq", str(old), str(new)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        # Both regions flip the per-region boolean (unchanged legacy signal).
        self.assertRegex(out, r"region=_double_free_fix[\s\S]*lifetime_hit=true")
        self.assertRegex(out, r"region=_arc_churn[\s\S]*lifetime_hit=true")
        # New aggregate: two lifetime regions, exactly one carrying a free delta.
        self.assertIn("XNU_CORE_LIFETIME_CHANGE_REGIONS=2", out)
        self.assertIn("XNU_CORE_LIFETIME_FREE_DELTA_REGIONS=1", out)
        # Ranked rows: the free-deletion region is emitted, flagged, and sorts first.
        self.assertRegex(
            out, r"lifetime_change region=_double_free_fix free_delta=true[\s\S]*del=.*_zfree")
        self.assertRegex(out, r"lifetime_change region=_arc_churn free_delta=false")
        free_idx = out.index("lifetime_change region=_double_free_fix")
        churn_idx = out.index("lifetime_change region=_arc_churn")
        self.assertLess(free_idx, churn_idx,
                        "free-delta region must rank above retain/release churn")

    def test_added_zeroing_call_is_init_class_not_lifetime(self):
        """An added ___bzero is the "memory initialization ... improved memory handling"
        fix class (CVE-2026-64775 shape). It must surface in the init channel, NOT the
        lifetime/UAF channel (bzero was wrongly inside LIFETIME_RE). A sibling region that
        gains a real _zfree must still be lifetime, proving the split is clean."""
        anchors = {
            0x2000: ["_init_fix"],
            0x2100: ["_uaf_fix"],
            0x2200: ["___bzero"],
            0x2300: ["_zfree"],
            0x2400: ["_ordinary_helper"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            build_fileset_kernelcache(
                old, anchors, sorted(anchors), 0x2000, 0x500,
                instructions={
                    0x2000: self.bl(0x2000, 0x2400),   # _ordinary_helper
                    0x2100: self.bl(0x2100, 0x2400),   # _ordinary_helper
                })
            build_fileset_kernelcache(
                new, anchors, sorted(anchors), 0x2000, 0x500,
                instructions={
                    0x2000: self.bl(0x2000, 0x2200),   # gains ___bzero (init class)
                    0x2100: self.bl(0x2100, 0x2300),   # gains _zfree (UAF/lifetime)
                })
            proc = subprocess.run(
                ["python3", str(SCRIPT), "--xnu-callseq", str(old), str(new)],
                capture_output=True, text=True, timeout=180)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = proc.stdout
        # The bzero region is init-class and is NOT misrouted to the lifetime channel.
        self.assertRegex(out, r"region=_init_fix[\s\S]*?init_hit=true")
        self.assertRegex(out, r"region=_init_fix[\s\S]*?lifetime_hit=false")
        # The free region is lifetime-class and is NOT counted as init.
        self.assertRegex(out, r"region=_uaf_fix[\s\S]*?lifetime_hit=true")
        self.assertRegex(out, r"region=_uaf_fix[\s\S]*?init_hit=false")
        # Aggregates: exactly one anchor per class, no cross-contamination.
        self.assertIn("XNU_CORE_INIT_CLASS_ANCHORS=1", out)
        self.assertIn("XNU_CORE_LIFETIME_CHANGE_REGIONS=1", out)
        self.assertRegex(out, r"init_class region=_init_fix[\s\S]*ins=.*___bzero")

    def build_pair(self, tmpdir, new_anchors, new_starts, new_text_size,
                   emit_function_starts=True):
        old = pathlib.Path(tmpdir) / "old.kc"
        new = pathlib.Path(tmpdir) / "new.kc"
        build_fileset_kernelcache(
            old, {0x2000: ["_anchor_a"], 0x2100: ["_anchor_b"]},
            [0x2000, 0x2080, 0x2100, 0x2180], 0x2000, 0x200,
            emit_function_starts=emit_function_starts)
        build_fileset_kernelcache(
            new, new_anchors, new_starts, 0x2000, new_text_size,
            emit_function_starts=emit_function_starts)
        return old, new

    def test_nm_typed_S_symbols_are_recovered_as_code_anchors(self):
        """The root cause: `S` is an nm fileset defect, not a stripped image."""
        with tempfile.TemporaryDirectory() as tmp:
            old, new = self.build_pair(
                tmp, {0x2000: ["_anchor_a"], 0x2140: ["_anchor_b"]},
                [0x2000, 0x2080, 0x2140, 0x21C0], 0x240)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertNotIn("# SKIPPED com.apple.kernel", out)
        self.assertIn("XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.kernel", out)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=0", out)
        self.assertRegex(out, r"(?m)^\?64\s+256->320\s+kernel\s+_anchor_a$")

    def test_single_function_anchor_still_ranks_semantic_growth(self):
        with tempfile.TemporaryDirectory() as tmp:
            old = pathlib.Path(tmp) / "old.kc"
            new = pathlib.Path(tmp) / "new.kc"
            anchors = {0x2000: ["_anchor_a"], 0x2100: ["_anchor_b"]}
            build_fileset_kernelcache(old, anchors, [0x2000, 0x2100], 0x2000, 0x200)
            build_fileset_kernelcache(new, {0x2000: ["_anchor_a"], 0x2140: ["_anchor_b"]},
                                      [0x2000, 0x2140], 0x2000, 0x240)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=1", out)
        self.assertRegex(out, r"(?m)^\+64\s+256->320\s+kernel\s+_anchor_a funcs=1->1$")

    def test_uniform_plus_four_is_bti_noise_not_a_semantic_row(self):
        """Must-still-fail edge: the arm64e GM adds `bti c` to ~half of all functions. A
        +4-per-function region is padding, and ranking it buries the real rows."""
        with tempfile.TemporaryDirectory() as tmp:
            old, new = self.build_pair(
                tmp, {0x2000: ["_anchor_a"], 0x2108: ["_anchor_b"]},
                [0x2000, 0x2084, 0x2108, 0x218C], 0x210)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=0", out)
        self.assertIn("XNU_CORE_FUNC_BTI_NOISE=2", out)
        self.assertNotRegex(out, r"(?m)^[+-]\d+\s+\d+->\d+\s+kernel\s+_anchor_")
        # Below the absolute floor: 2 BTI regions is not a toolchain bump, so the pair must
        # NOT be flagged contaminated even though 100% of the changed set is +4 pad.
        self.assertIn("XNU_CORE_FUNC_CODEGEN_CONTAMINATED=0", out)

    def test_identical_image_emits_no_rows_but_reports_analyzed(self):
        """Opposite edge: an unchanged pair must be `analyzed, nothing changed`, which is
        exactly the state the old `XNU_CORE_UNANALYZED=0` trailer could not express."""
        with tempfile.TemporaryDirectory() as tmp:
            old, new = self.build_pair(
                tmp, {0x2000: ["_anchor_a"], 0x2100: ["_anchor_b"]},
                [0x2000, 0x2080, 0x2100, 0x2180], 0x200)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertIn("XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.kernel", out)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=0", out)
        self.assertNotRegex(out, r"(?m)^[+-]\d+\s+\d+->\d+\s+kernel\s")

    def test_image_without_function_starts_falls_back_and_says_so(self):
        """Must-still-pass edge: when the channel cannot run, the pre-existing SKIPPED +
        export-delta behaviour survives, and the distinct trailer reports zero coverage
        instead of letting `XNU_CORE_UNANALYZED=0` imply the core was analyzed."""
        with tempfile.TemporaryDirectory() as tmp:
            old, new = self.build_pair(
                tmp, {0x2000: ["_anchor_a"], 0x2140: ["_anchor_b"]},
                [0x2000, 0x2080, 0x2140, 0x21C0], 0x240, emit_function_starts=False)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertIn("# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)", out)
        self.assertIn("XNU_CORE_FUNC_ANALYZED=0 kext=com.apple.kernel", out)
        self.assertIn("# XNU-CORE EXPORT DELTA com.apple.kernel:", out)
        self.assertIn("XNU_CORE_UNANALYZED=0", out)


class XNUCoreMeasuredFunctionChannelTests(unittest.TestCase):
    """Measured on the staged 27.0 intra-train pair that advisory 149035's Kernel CVEs were
    published against. The counts are the differ's own output on real images, not a model
    estimate: re-anchoring 6115 section-typed anchors on LC_FUNCTION_STARTS reduces 99
    changed regions to 21 rows once the uniform arm64e `+4` is filtered."""

    OLD = pathlib.Path("work/variant-kernel/26A5425a/kernelcache.release.mac14j")
    NEW = pathlib.Path("work/variant-kernel/26A428/kernelcache.release.mac14j")

    @classmethod
    def setUpClass(cls):
        if not cls.OLD.exists() or not cls.NEW.exists():
            cls.out = None
            return
        proc = subprocess.run(["python3", str(SCRIPT), str(cls.OLD), str(cls.NEW)],
                              capture_output=True, text=True, timeout=900)
        if proc.returncode == 3:
            # EXIT_NO_TEXT_SYMBOLS: a staged kernelcache present on disk but stripped
            # or truncated (no local text symbols) is not analyzable. Treat it like an
            # absent stage and skip, rather than erroring the whole measured class.
            cls.out = None
            return
        assert proc.returncode == 0, proc.stderr
        cls.out = proc.stdout

    def setUp(self):
        if self.out is None:
            self.skipTest("measured 26A5425a/26A428 kernelcache pair is not staged")

    def test_xnu_core_is_no_longer_skipped(self):
        self.assertNotIn("# SKIPPED com.apple.kernel", self.out)
        self.assertIn("XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.kernel", self.out)

    def test_named_advisory_regions_are_emitted(self):
        for region in ("_sysctlbyname", "_vsock_reset_transport", "_kpc_set_running_external",
                       "_cons_cinput", "_copyout"):
            self.assertRegex(self.out, rf"(?m)^\?[-]?\d+\s+\d+->\d+\s+kernel\s+{region}$")

    def test_ranked_head_is_order_ten_not_order_hundred_thousand(self):
        """The pre-fix nm lane fabricated 90-190 KB rows for this image; the point of the
        channel is a head a human can read."""
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=0", self.out)
        self.assertIn("# XNU-CORE FUNC LAYOUT-AMBIGUOUS: 21 region(s)", self.out)
        self.assertIn("XNU_CORE_FUNC_BTI_NOISE=78", self.out)

    def test_cross_toolchain_pair_is_flagged_codegen_contaminated(self):
        """Real-data check: 78/99 changed regions are uniform +4 on this beta->GM pair, so the
        differ must flag it so the pipeline falls back to the same-toolchain GM->GM pair."""
        self.assertIn("XNU_CORE_FUNC_CODEGEN_CONTAMINATED=1", self.out)
        self.assertIn("# XNU-CORE CODEGEN-CONTAMINATED com.apple.kernel:", self.out)
        rows = [l for l in self.out.splitlines()
                if re.match(r"^\?[-]?\d+\s+\d+->\d+\s+kernel\s", l)]
        self.assertLess(len(rows), 100, "\n".join(rows[:10]))

    def test_identical_image_produces_no_semantic_rows(self):
        """Opposite edge on the real image: a no-op pair may not manufacture rows."""
        proc = subprocess.run(["python3", str(SCRIPT), str(self.NEW), str(self.NEW)],
                              capture_output=True, text=True, timeout=900)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.kernel", proc.stdout)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=0", proc.stdout)


class DifferIdentityStampTests(unittest.TestCase):
    """The analyzer identity the artifact header carries.

    `source_rev` records repo HEAD and moves on every unrelated commit, so it can never
    answer "was this artifact produced by the CURRENT analyzer?". `differ_sha256` can, and
    cmd/appleworm-mem/apple_cves.go recomputes it byte-for-byte to invalidate certifications
    minted by an older differ. Drift in either construction silently inverts the contract.
    """

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location(
            "vkd", str(ROOT / "scripts" / "variant-kernel-diff.py"))
        cls.vkd = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.vkd)

    def test_identity_is_stable_and_hex(self):
        first = self.vkd.differ_identity()
        self.assertRegex(first, r"^[0-9a-f]{64}$")
        self.assertEqual(first, self.vkd.differ_identity())

    def test_identity_covers_both_analyzer_sources(self):
        self.assertEqual(
            sorted(self.vkd.DIFFER_SOURCES),
            ["scripts/kernel-func-diff.py", "scripts/variant-kernel-diff.py"])

    def test_identity_changes_when_an_analyzer_source_changes(self):
        """Opposite edge: an unrelated file must NOT move the identity, or every artifact
        would read as stale on every commit -- the exact failure `source_rev` had."""
        target = ROOT / "scripts" / "kernel-func-diff.py"
        original = target.read_bytes()
        before = self.vkd.differ_identity()
        try:
            target.write_bytes(original + b"\n# identity probe\n")
            self.assertNotEqual(before, self.vkd.differ_identity())
        finally:
            target.write_bytes(original)
        self.assertEqual(before, self.vkd.differ_identity())

    def test_header_carries_the_stamp(self):
        header = self.vkd.header_lines(
            "macos", "A__B", {"old_version": "26.5.2", "new_version": "26.6"},
            str(ROOT / "scripts" / "kernel-func-diff.py"),
            str(ROOT / "scripts" / "variant-kernel-diff.py"),
            1.0, 373, "REV", 0, time.time())
        joined = "\n".join(header)
        self.assertIn(f"differ_sha256={self.vkd.differ_identity()}", joined)
        self.assertTrue(joined.startswith("# appleworm-kernel-variant-diff"))

    def test_cached_artifact_requires_current_differ_identity(self):
        current = self.vkd.differ_identity()
        self.assertFalse(self.vkd.artifact_differ_current(
            "# KERNEL_FUNC_DIFF_SYMBOLIZED=1\n"))
        self.assertFalse(self.vkd.artifact_differ_current(
            "# differ_sha256=" + ("0" * 64) + "\n"))
        self.assertTrue(self.vkd.artifact_differ_current(
            "# differ_sha256=" + current + "\n"))

    def test_unknown_differ_identity_fails_open_for_cache_reuse(self):
        original = self.vkd.differ_identity
        try:
            self.vkd.differ_identity = lambda: "UNKNOWN"
            self.assertTrue(self.vkd.artifact_differ_current(
                "# KERNEL_FUNC_DIFF_SYMBOLIZED=1\n"))
        finally:
            self.vkd.differ_identity = original


def build_contamination_pair(tmpdir, bti_count, semantic_count,
                             step=0x40, bti_delta=4, sem_delta=0x40):
    """Build a fileset pair of single-function anchors where `bti_count` regions grow by the
    uniform +4 BTI pad and `semantic_count` regions grow by a real body delta. Successor names
    never change, so each region is classified purely by its own extent delta."""
    k = bti_count + semantic_count
    names = [f"_a{i:02d}" for i in range(k)]
    old = pathlib.Path(tmpdir) / "old.kc"
    new = pathlib.Path(tmpdir) / "new.kc"
    old_addrs = [0x2000 + i * step for i in range(k)]
    build_fileset_kernelcache(
        old, {addr: [names[i]] for i, addr in enumerate(old_addrs)},
        list(old_addrs), 0x2000, k * step)
    deltas = [bti_delta] * bti_count + [sem_delta] * semantic_count
    new_addrs, cur = [], 0x2000
    for i in range(k):
        new_addrs.append(cur)
        cur += step + deltas[i]
    build_fileset_kernelcache(
        new, {addr: [names[i]] for i, addr in enumerate(new_addrs)},
        list(new_addrs), 0x2000, cur - 0x2000)
    return old, new


class XNUCoreCodegenContaminationTests(unittest.TestCase):
    """Defect #2 of the 149035 core-xnu cluster: the standing 27-train diff uses a beta->GM
    pair that crosses an arm64e toolchain bump, flooding the changed set with uniform +4 BTI
    pads so real fixes cannot be ranked. The differ must flag such a pair so the pipeline
    re-diffs the same-toolchain GM->GM pair instead of rotting the whole cluster at needs-diff."""

    KERNEL_STUB_NM = XNUCoreFunctionChannelTests.KERNEL_STUB_NM

    def test_bti_majority_flags_pair_codegen_contaminated(self):
        """Exact failing scenario: >50% of changed functions grow by exactly the BTI pad (and
        above the absolute floor) -> the pair is flagged, while the real semantic rows survive."""
        with tempfile.TemporaryDirectory() as tmp:
            old, new = build_contamination_pair(tmp, bti_count=9, semantic_count=3)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertIn("XNU_CORE_FUNC_BTI_NOISE=9", out)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=3", out)
        self.assertIn("XNU_CORE_FUNC_CODEGEN_CONTAMINATED=1", out)
        self.assertIn("# XNU-CORE CODEGEN-CONTAMINATED com.apple.kernel: 9/12", out)
        # The flag is a warning, not suppression: the three real fixes must still print.
        self.assertRegex(out, r"(?m)^\+64\s+\d+->\d+\s+kernel\s+_a")

    def test_semantic_majority_is_not_codegen_contaminated(self):
        """Opposite edge: a same-toolchain pair whose BTI fraction is below both the ratio and
        the floor stays usable, with every semantic fix ranked."""
        with tempfile.TemporaryDirectory() as tmp:
            old, new = build_contamination_pair(tmp, bti_count=3, semantic_count=9)
            out = run_diff_images(old, new, self.KERNEL_STUB_NM, self.KERNEL_STUB_NM)
        self.assertIn("XNU_CORE_FUNC_BTI_NOISE=3", out)
        self.assertIn("XNU_CORE_FUNC_SEMANTIC=9", out)
        self.assertIn("XNU_CORE_FUNC_CODEGEN_CONTAMINATED=0", out)
        self.assertNotIn("# XNU-CORE CODEGEN-CONTAMINATED", out)


if __name__ == "__main__":
    unittest.main()

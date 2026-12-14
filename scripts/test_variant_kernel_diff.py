#!/usr/bin/env python3
"""Paired adversarial guards for scripts/variant-kernel-diff.py.

Overseer source request 2026-08-31-kernel-diff-consumer.md: kernelcaches were staged for
ten macOS builds while `work/variant-kernel/diff/` never existed, because no producer ran
`scripts/kernel-func-diff.py`. The completeness guard still reported ok=true, so a green
dashboard covered zero kernel analysis.

Each test below pins a fix AND the neighbouring valid behaviour that must survive it:

  device pairing  - cross-naming-scheme candidates (25F84 `VirtualMac2,1` vs 25G72 `vma2`)
                    must pair from their fileset-entry sets, the WIDEST match must win,
                    and genuinely different hardware must refuse to pair rather than
                    produce a kext-set-noise diff.
  row attribution - a row is marked only when the artifact carries a signal for an image
                    the row names. The must-still-fail edges are the ones that would
                    rebuild the green-dashboard defect: an unchanged `+0 -0` export delta,
                    an image absent from the artifact, and a row from the wrong release.
"""
import importlib.util
import os
import pathlib
import tempfile
from types import SimpleNamespace
import unittest

SCRIPT = pathlib.Path(__file__).with_name("variant-kernel-diff.py")
_spec = importlib.util.spec_from_file_location("variant_kernel_diff", SCRIPT)
vkd = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(vkd)


class DevicePairingTests(unittest.TestCase):
    """select_device_pair identifies a device from inside the image, not from its name."""

    def _select(self, old_map, new_map):
        real_candidates = vkd.candidates
        real_entries = vkd.fileset_entries
        table = {**old_map, **new_map}
        vkd.candidates = lambda d: sorted(p for p in table if p.startswith(d + "/"))
        vkd.fileset_entries = lambda p: frozenset(table.get(p, ()))
        try:
            return vkd.select_device_pair("old", "new")
        finally:
            vkd.candidates = real_candidates
            vkd.fileset_entries = real_entries

    def test_pairs_across_naming_schemes(self):
        """`VirtualMac2,1` -> `vma2` must pair: the names share nothing, the kexts match."""
        vm = {"com.apple.kernel", "com.apple.driver.AppleVirtIO", "com.apple.filesystems.apfs"}
        old_path, new_path, jaccard, common = self._select(
            {"old/25F84__MacOS/kernelcache.release.VirtualMac2,1": vm},
            {"new/kernelcache.release.vma2": vm},
        )
        self.assertEqual(old_path, "old/25F84__MacOS/kernelcache.release.VirtualMac2,1")
        self.assertEqual(new_path, "new/kernelcache.release.vma2")
        self.assertEqual(jaccard, 1.0)
        self.assertEqual(common, 3)

    def test_widest_matched_pair_wins_over_narrower_perfect_match(self):
        """Two exact matches: the diff must cover the device with more kexts."""
        vm = {"com.apple.kernel", "com.apple.driver.AppleVirtIO"}
        laptop = {"com.apple.kernel", "com.apple.AGXG16X", "com.apple.driver.AppleSMC",
                  "com.apple.iokit.IOGPUFamily"}
        old_path, new_path, jaccard, common = self._select(
            {"old/kernelcache.release.VirtualMac2,1": vm,
             "old/kernelcache.release.Mac16,5_6_7_8_9_11": laptop},
            {"new/kernelcache.release.vma2": vm,
             "new/kernelcache.release.mac16j": laptop},
        )
        self.assertEqual(old_path, "old/kernelcache.release.Mac16,5_6_7_8_9_11")
        self.assertEqual(new_path, "new/kernelcache.release.mac16j")
        self.assertEqual(jaccard, 1.0)
        self.assertEqual(common, 4)

    def test_different_hardware_refuses_to_pair(self):
        """Must still fail: unrelated kext sets are not a build delta."""
        old_path, new_path, jaccard, _common = self._select(
            {"old/kernelcache.release.Mac16,5": {"com.apple.kernel", "com.apple.AGXG16X",
                                                 "com.apple.driver.AppleSMC"}},
            {"new/kernelcache.release.vma2": {"com.apple.kernel", "com.apple.driver.AppleVirtIO",
                                              "com.apple.driver.AppleVirtIONet"}},
        )
        self.assertIsNone(old_path)
        self.assertIsNone(new_path)
        self.assertEqual(jaccard, 0.0)

    def test_symbol_less_candidate_is_not_a_device(self):
        """`.a2s` siblings carry zero fileset entries and must never be selected."""
        vm = {"com.apple.kernel", "com.apple.driver.AppleVirtIO"}
        old_path, new_path, _j, _c = self._select(
            {"old/kernelcache.release.vma2.a2s": set(), "old/kernelcache.release.vma2": vm},
            {"new/kernelcache.release.vma2.a2s": set(), "new/kernelcache.release.vma2": vm},
        )
        self.assertEqual(old_path, "old/kernelcache.release.vma2")
        self.assertEqual(new_path, "new/kernelcache.release.vma2")


# Real kernel-func-diff.py stdout shape, measured on the staged 25F84->25G72 pair.
ARTIFACT = """# appleworm-kernel-variant-diff
# old=203141 new=203163 common text funcs; 455 GREW (patch-added-guard candidates)
# SKIPPED com.apple.AppleFSCompression.AppleFSCompressionTypeDataless: no local text symbols (stripped fileset)
# XNU-CORE EXPORT DELTA com.apple.AppleFSCompression.AppleFSCompressionTypeDataless: old=1 new=1 +0 -0
XNU_CORE_BOUNDS_CHECK_SPLITS=0
# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)
# XNU-CORE EXPORT DELTA com.apple.kernel: old=6894 new=6896 +2 -0
+EXPORT kernel           _upl_phys_page
#   family _upl_: _upl_dirty_page _upl_get_size
XNU_CORE_BOUNDS_CHECK_SPLITS=1
anchor_class=bounds-check-split
base_sym=_upl_phys_page
+564    3660->4224  apfs             _nx_checkpoint_traverse
?108     372->480   IOSurface        __ZN19IOSurfaceMemoryPool14taskCanUsePoolEP4task
XNU_CORE_UNANALYZED=0
"""

# Same pair shape, but the XNU core did not move: the honest state is "still needs-diff".
QUIET_ARTIFACT = """# old=203141 new=203141 common text funcs; 0 GREW (patch-added-guard candidates)
# SKIPPED com.apple.kernel: no local text symbols (stripped fileset)
# XNU-CORE EXPORT DELTA com.apple.kernel: old=6894 new=6894 +0 -0
XNU_CORE_BOUNDS_CHECK_SPLITS=0
XNU_CORE_UNANALYZED=0
"""


class RowAttributionTests(unittest.TestCase):
    def test_export_split_and_ranked_rows_are_signals(self):
        delta, ranked = vkd.artifact_signals(ARTIFACT)
        self.assertTrue(delta["com.apple.kernel"])
        self.assertTrue(vkd.image_covered("com.apple.kernel", delta, ranked))
        # Ranked rows print only the last bundle-id component; callers match on the same rule.
        self.assertIn("apfs", ranked)
        self.assertTrue(vkd.image_covered("com.apple.filesystems.apfs", delta, ranked))
        # LAYOUT-AMBIGUOUS rows are still a per-image signal worth triaging.
        self.assertTrue(vkd.image_covered("com.apple.iokit.IOSurface", delta, ranked))

    def test_unchanged_export_set_is_not_a_signal(self):
        """Must still fail: `+0 -0` with no split must leave the row at needs-diff."""
        delta, ranked = vkd.artifact_signals(QUIET_ARTIFACT)
        self.assertFalse(delta["com.apple.kernel"])
        self.assertFalse(vkd.image_covered("com.apple.kernel", delta, ranked))

    def test_zero_splits_does_not_promote_an_unchanged_sibling(self):
        """The `+0 -0` fileset above the kernel row must not inherit the kernel's split."""
        delta, ranked = vkd.artifact_signals(ARTIFACT)
        image = "com.apple.AppleFSCompression.AppleFSCompressionTypeDataless"
        self.assertFalse(delta[image])
        self.assertFalse(vkd.image_covered(image, delta, ranked))

    def test_image_absent_from_artifact_is_not_covered(self):
        """Must still fail: a pair artifact is not evidence for an image it never names."""
        delta, ranked = vkd.artifact_signals(ARTIFACT)
        self.assertFalse(vkd.image_covered("com.apple.driver.AppleUSBHostBillboardDevice",
                                           delta, ranked))

    def test_guard_counter_is_kernel_signal(self):
        artifact = "# appleworm-kernel-variant-diff\nXNU_CORE_GUARD_WRITE_CLASS=1\n"
        delta, ranked = vkd.artifact_signals(artifact)
        self.assertTrue(delta["com.apple.kernel"])
        self.assertTrue(vkd.image_covered("com.apple.kernel", delta, ranked))

    def test_lifetime_counter_is_kernel_signal(self):
        artifact = (
            "# appleworm-kernel-variant-diff\n"
            "XNU_CORE_LIFETIME_CHANGE_REGIONS=1\n"
            "XNU_CORE_LIFETIME_FREE_DELTA_REGIONS=1\n"
            "lifetime_change region=_IOVideoDevice_free free_delta=true del=_zfree ins=\n"
        )
        delta, ranked = vkd.artifact_signals(artifact)
        self.assertTrue(delta["com.apple.kernel"])
        self.assertTrue(vkd.image_covered("com.apple.kernel", delta, ranked))

    def test_zero_lifetime_counter_is_not_kernel_signal(self):
        artifact = "# appleworm-kernel-variant-diff\nXNU_CORE_LIFETIME_FREE_DELTA_REGIONS=0\n"
        delta, ranked = vkd.artifact_signals(artifact)
        self.assertFalse(delta["com.apple.kernel"])
        self.assertFalse(vkd.image_covered("com.apple.kernel", delta, ranked))

    # A cross-toolchain (beta -> GM) pair carries real-looking kernel signal in every channel
    # (export delta, callseq regions, ranked rows), but kernel-func-diff.py tags it
    # XNU_CORE_FUNC_CODEGEN_CONTAMINATED=1 because the candidate list is a uniform +4B BTI pad.
    # The sibling apfs row is genuine on the same pair and must still attribute.
    _CONTAM_BODY = (
        "# XNU-CORE EXPORT DELTA com.apple.kernel: old=6894 new=6896 +2 -0\n"
        "XNU_CORE_CALLSEQ_REGIONS_CHANGED=5466\n"
        "XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.kernel\n"
        "XNU_CORE_FUNC_SEMANTIC=97\n"
        "XNU_CORE_FUNC_BTI_NOISE=78\n"
        "XNU_CORE_FUNC_CODEGEN_CONTAMINATED=%d\n"
        "+8       1000->1008  kernel           _some_leaf funcs=1->1\n"
        "+564     3660->4224  apfs             _nx_checkpoint_traverse\n"
    )

    def test_codegen_contaminated_pair_does_not_attribute_kernel(self):
        """A codegen-contaminated pair must NOT certify a com.apple.kernel CVE row: its leaf
        list is BTI-pad noise, so the row stays needs-diff for the same-toolchain pair."""
        delta, ranked = vkd.artifact_signals(self._CONTAM_BODY % 1)
        self.assertFalse(vkd.image_covered("com.apple.kernel", delta, ranked))
        self.assertNotIn("kernel", ranked)
        # Non-xnu signal on the same pair is unaffected: the apfs row still attributes.
        self.assertTrue(vkd.image_covered("com.apple.filesystems.apfs", delta, ranked))

    def test_same_toolchain_pair_still_attributes_kernel(self):
        """Opposite edge: the identical artifact with CODEGEN_CONTAMINATED=0 (a same-toolchain
        GM->GM pair) must still attribute the kernel row, or the gate would blind every diff."""
        delta, ranked = vkd.artifact_signals(self._CONTAM_BODY % 0)
        self.assertTrue(vkd.image_covered("com.apple.kernel", delta, ranked))
        self.assertTrue(vkd.image_covered("com.apple.filesystems.apfs", delta, ranked))


class VersionSeriesMatchTests(unittest.TestCase):
    """mark_pair_rows admits a CVE row to a diff pair by version TRAIN, not exact string.

    Measured defect (2026-10-01): the Apple CVE matrix labels the macOS-27 cohort
    `version="27"` (178 needs-diff rows) while the kernel-stage manifest labels every
    build with its dotted point release (`"27.0"`, `"27.0.1"`). The old exact compare
    `"27" != "27.0"` silently skipped the ENTIRE macOS-27 cohort, so the kernel variant
    lane produced the `26A5425a__26A428` artifact yet attributed zero rows and the
    top-queue kernel CVEs sat at needs-diff forever. image_covered remains the real
    gate, so admitting the train cannot false-attribute.
    """

    def test_major_row_matches_point_release_pair(self):
        """The fix: a `27` row is bracketed by any 27.x fixed build."""
        self.assertTrue(vkd.version_series_match("27", "27.0"))
        self.assertTrue(vkd.version_series_match("27", "27.0.1"))
        self.assertTrue(vkd.version_series_match("26.6", "26.6.1"))

    def test_exact_match_still_admits(self):
        """Opposite edge: the pre-existing exact-match case must survive the loosening."""
        self.assertTrue(vkd.version_series_match("27.0", "27.0"))
        self.assertTrue(vkd.version_series_match("26.6", "26.6"))

    def test_wrong_train_is_refused(self):
        """Must still fail: a different major/minor train must never be admitted."""
        self.assertFalse(vkd.version_series_match("27", "26.6"))
        self.assertFalse(vkd.version_series_match("27", "28.0"))
        # Dot-boundary: `27` must not prefix-match `270`.
        self.assertFalse(vkd.version_series_match("27", "270"))
        # Empty either side is not a match.
        self.assertFalse(vkd.version_series_match("", "27.0"))
        self.assertFalse(vkd.version_series_match("27", ""))

    def test_more_specific_row_than_fix_build_is_refused(self):
        """Must still fail: a later point-release-only CVE (`27.0.1`) is NOT bracketed by
        an earlier build (`27.0`); the reverse direction must not match."""
        self.assertFalse(vkd.version_series_match("27.0.1", "27.0"))


class SymbolizationTrailerTests(unittest.TestCase):
    """A cached artifact is only trusted when it proves it analyzed something.

    Measured defect (2026-09-02): the cached short-circuit set `diffed=True` for any
    existing file, so four iOS/iPadOS artifacts containing `# old=0 new=0 common text
    funcs` were re-certified as completed kernel diffs on every pass. The producer now
    reads the differ's typed trailer, recomputes a pre-trailer artifact rather than
    trusting it, and returns a soft `unsymbolized-kernelcache` blocker for an image pair
    that carries no symbols on either side.
    """

    HEADER = "# appleworm-kernel-variant-diff\n# platform=ios pair=23F84__23G71\n"

    def test_unsymbolized_artifact_is_not_trusted(self):
        text = self.HEADER + "# old=0 new=0 common text funcs; 0 GREW\n" \
            "KERNEL_FUNC_DIFF_SYMBOLIZED=0 old_symbol_filesets=0 new_symbol_filesets=0\n"
        self.assertIs(vkd.artifact_symbolized(text), False)

    def test_pre_trailer_artifact_is_unknown_not_trusted(self):
        """The eight artifacts already on disk predate the trailer; they must be recomputed,
        never counted, because they cannot prove whether anything was analyzed."""
        text = self.HEADER + "# old=0 new=0 common text funcs; 0 GREW\nXNU_CORE_UNANALYZED=0\n"
        self.assertIsNone(vkd.artifact_symbolized(text))

    def test_symbolized_artifact_is_trusted(self):
        """Opposite edge: a real macOS artifact must keep short-circuiting, not be recomputed
        on every pass at ~5s of nm per 124 MB image."""
        text = self.HEADER + "# old=204274 new=204284 common text funcs; 177 GREW\n" \
            "KERNEL_FUNC_DIFF_SYMBOLIZED=1 old_symbol_filesets=353 new_symbol_filesets=353\n"
        self.assertIs(vkd.artifact_symbolized(text), True)

    def test_missing_cached_artifact_enters_recompute_path(self):
        """A fresh pair has no cached text; cache validation must not read an unset local."""
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            old_root = root / "kernel" / "OLD"
            new_root = root / "kernel" / "NEW"
            old_root.mkdir(parents=True)
            new_root.mkdir(parents=True)
            real_kernel_root = vkd.kernel_root
            real_select = vkd.select_device_pair
            vkd.kernel_root = lambda _platform: str(root / "kernel")
            vkd.select_device_pair = lambda _old, _new: ("old.kc", "new.kc", 1.0, 1)
            try:
                result = vkd.run_pair(
                    "ios",
                    {"version": "1", "build": "OLD"},
                    {"version": "2", "build": "NEW"},
                    str(root / "diff"),
                    SimpleNamespace(force=False, dry_run=True, no_mark=True),
                    "test-rev",
                )
            finally:
                vkd.kernel_root = real_kernel_root
                vkd.select_device_pair = real_select
        self.assertEqual(result["blocker"], "dry-run")


class BlockerSeverityTests(unittest.TestCase):
    """Only a pair whose inputs both exist and still failed may fail the autostage caller.

    The consumer runs on every autostage pass, and the oldest manifest pair sits outside the
    window Apple still serves, so `missing-input` is permanent. Failing on it would print a
    WARN forever and train the loop to ignore the step, which is how the original defect
    (staged caches, no diffs, green guard) stayed invisible.
    """

    def test_producer_failures_are_defects(self):
        for blocker in ("differ-failed: boom", "differ-empty: ", "device-mismatch"):
            with self.subTest(blocker=blocker):
                self.assertTrue(vkd.is_defect(blocker))

    def test_expected_skips_are_not_defects(self):
        # `unsymbolized-kernelcache` is an INPUT property (Apple ships iOS/iPadOS
        # kernelcaches stripped), terminal for the pair and unfixable by re-running the
        # differ, so it must not print a producer WARN on every scheduled pass. Coverage
        # accounting still counts it as zero analysis, never as a completed diff.
        for blocker in ("", "missing-input", "dry-run", "locked",
                        "unsymbolized-kernelcache: carries no symbol table"):
            with self.subTest(blocker=blocker):
                self.assertFalse(vkd.is_defect(blocker))

    def test_soft_blocker_prefix_is_not_defeated_by_a_detail_suffix(self):
        # Blocker strings carry `code: detail`; severity keys off the code, never a substring.
        self.assertFalse(vkd.is_defect("missing-input: 25D2140 kernelcache absent"))
        self.assertTrue(vkd.is_defect("differ-failed: missing-input mentioned in stderr"))


class OrphanArtifactSweepTests(unittest.TestCase):
    """Staleness is a property of the artifact on disk, not of the manifest adjacency window.

    Source request kernel-variant-diff-drops-cross-train-fix-boundary-pair-2026-09-24.md: when
    the manifest rolled to the 27.0-only train, the previous-train GM (25G76) left the adjacency
    loop, so the cross-train boundary pair 25G76 -> 26A5388g stopped being enumerated. Its
    pre-fix artifact (no `differ_sha256`) was neither recomputed nor deleted, so the whole
    macOS-27 kernel fix cluster read as uncovered off obsolete-differ bytes.

    Each test pins the fix AND the neighbouring valid behaviour that must survive it.
    """

    CURRENT = "a" * 64

    def _write(self, diff_dir, name, *, differ_sha, old_ver="26.6.1", new_ver="27.0"):
        idstamp = f" differ_sha256={differ_sha}" if differ_sha else ""
        header = (
            "# appleworm-kernel-variant-diff\n"
            f"# platform=macos pair={name[:-4]} old_version={old_ver} new_version={new_ver}\n"
            f"# source_rev=deadbeef{idstamp}\n"
            "KERNEL_FUNC_DIFF_SYMBOLIZED=1\n"
        )
        (diff_dir / name).write_text(header)

    def _run(self, staged_builds, files, enumerated):
        recomputed = []

        def fake_run_pair(platform, older, newer, diff_dir, args, rev):
            key = f"{older['build']}__{newer['build']}"
            recomputed.append((key, older.get("version"), newer.get("version")))
            return {"pair": key, "diffed": True, "blocker": "", "marked": []}

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            kroot = root / "variant-kernel"
            diff_dir = kroot / "diff"
            diff_dir.mkdir(parents=True)
            for b in staged_builds:
                (kroot / b).mkdir(parents=True)
            for name, sha in files.items():
                self._write(diff_dir, name, differ_sha=sha)
            real_kroot, real_run, real_ident = vkd.kernel_root, vkd.run_pair, vkd.differ_identity
            vkd.kernel_root = lambda platform: str(kroot)
            vkd.run_pair = fake_run_pair
            vkd.differ_identity = lambda: self.CURRENT
            try:
                out = list(vkd.sweep_orphan_artifacts(
                    "macos", str(diff_dir), enumerated,
                    SimpleNamespace(limit=0, force=False, dry_run=False, no_mark=True), "rev"))
            finally:
                vkd.kernel_root, vkd.run_pair, vkd.differ_identity = real_kroot, real_run, real_ident
        return recomputed, out

    def test_stale_orphan_pair_is_recomputed(self):
        # The fix: a stale artifact whose builds left the manifest window is recomputed, with
        # versions read straight from its header so mark_pair_rows can still attribute rows.
        recomputed, out = self._run(
            staged_builds=["25G76", "26A5388g"],
            files={"25G76__26A5388g.txt": ""},   # no differ_sha256 -> stale
            enumerated=set())
        self.assertEqual(recomputed, [("25G76__26A5388g", "26.6.1", "27.0")])
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["orphan_sweep"])

    def test_fresh_orphan_is_left_untouched(self):
        # Opposite edge: an orphan whose differ identity is CURRENT is trusted, never rebuilt --
        # otherwise the sweep would re-run every good artifact on every pass.
        recomputed, out = self._run(
            staged_builds=["25G76", "26A5388g"],
            files={"25G76__26A5388g.txt": self.CURRENT},
            enumerated=set())
        self.assertEqual(recomputed, [])
        self.assertEqual(out, [])

    def test_enumerated_pair_is_not_double_run(self):
        # Opposite edge: a stale artifact the adjacency loop already owns must not be recomputed
        # a second time by the sweep.
        recomputed, _ = self._run(
            staged_builds=["25G72", "25G76"],
            files={"25G72__25G76.txt": ""},
            enumerated={"25G72__25G76"})
        self.assertEqual(recomputed, [])

    def test_orphan_without_staged_inputs_is_skipped(self):
        # Opposite edge: a stale orphan whose kernelcache tree is gone (an older build Apple no
        # longer serves) cannot be recomputed, so it is skipped rather than crashing the pass.
        recomputed, out = self._run(
            staged_builds=["26A5388g"],            # 25G76 tree absent
            files={"25G76__26A5388g.txt": ""},
            enumerated=set())
        self.assertEqual(recomputed, [])
        self.assertEqual(out, [])

    def test_reconstruct_falls_back_to_manifest_versions(self):
        # When a pre-trailer artifact header carries no version stamps, the new build's version
        # is recovered from the manifest so row attribution still works after recompute.
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            kroot = root / "variant-kernel"
            diff_dir = kroot / "diff"
            diff_dir.mkdir(parents=True)
            (kroot / "25G76").mkdir()
            (kroot / "26A5388g").mkdir()
            (diff_dir / "25G76__26A5388g.txt").write_text("# appleworm-kernel-variant-diff\nno versions here\n")
            real_kroot, real_manifest = vkd.kernel_root, vkd.manifest_targets
            vkd.kernel_root = lambda platform: str(kroot)
            vkd.manifest_targets = lambda platform: [{"build": "26A5388g", "version": "27.0"}]
            try:
                older, newer = vkd.orphan_pair_from_artifact("macos", str(diff_dir), "25G76__26A5388g.txt")
            finally:
                vkd.kernel_root, vkd.manifest_targets = real_kroot, real_manifest
        self.assertEqual(newer, {"build": "26A5388g", "version": "27.0"})
        self.assertEqual(older["build"], "25G76")

    def test_non_pair_filename_is_ignored(self):
        # A summary/other .txt that is not a `<old>__<new>` pair artifact must never be treated
        # as a diff pair.
        self.assertIsNone(vkd.orphan_pair_from_artifact("macos", "/tmp", "summary.txt"))


class LockRecoveryTests(unittest.TestCase):
    """acquire_lock reclaims an abandoned lock but never steals a live one.

    This is the fix for the wedge: a run killed between makedirs and the finally rmdir
    left the empty lock dir forever, so every scheduler invocation returned
    blocker=locked and the kernel-CVE diff lane silently no-oped (a real 175h stale
    lock sat on work/macos-kernel-diff.lock).
    """

    def _lock(self):
        d = tempfile.mkdtemp()
        return pathlib.Path(d) / "macos-kernel-diff.lock", d

    def test_fresh_acquire_writes_holder(self):
        lock, _root = self._lock()
        summary = {}
        self.assertTrue(vkd.acquire_lock(str(lock), summary))
        self.assertNotIn("blocker", summary)
        self.assertNotIn("reclaimed_stale_lock", summary)
        self.assertTrue((lock / "holder").exists())
        vkd._release_lock(str(lock))
        self.assertFalse(lock.exists())

    def test_live_holder_is_respected_not_stolen(self):
        # MUST-FAIL guard: a lock whose holder pid is THIS live process, inside the age
        # window, must block a second acquirer. Reclaiming it would corrupt a running pass.
        lock, _root = self._lock()
        vkd.acquire_lock(str(lock), {})          # our own pid becomes the holder, fresh mtime
        summary = {}
        self.assertFalse(vkd.acquire_lock(str(lock), summary))
        self.assertEqual(summary.get("blocker"), "locked")
        self.assertNotIn("reclaimed_stale_lock", summary)

    def test_dead_holder_is_reclaimed(self):
        # Opposite edge: a holder pid that no longer exists is an abandoned run; reclaim it.
        lock, _root = self._lock()
        os.makedirs(lock)
        dead_pid = _find_dead_pid()
        with open(lock / "holder", "w") as fh:
            fh.write(f"{dead_pid}\n{int(__import__('time').time())}\n")
        summary = {}
        self.assertTrue(vkd.acquire_lock(str(lock), summary))
        self.assertNotIn("blocker", summary)
        self.assertIn("holder-dead", summary.get("reclaimed_stale_lock", ""))
        vkd._release_lock(str(lock))

    def test_aged_live_holder_is_reclaimed(self):
        # Opposite edge: even a live pid is reclaimed once the lock ages past the window,
        # which bounds the PID-reuse false-positive to a single wait instead of a wedge.
        lock, _root = self._lock()
        os.makedirs(lock)
        with open(lock / "holder", "w") as fh:
            fh.write(f"{os.getpid()}\n0\n")
        old = __import__('time').time() - (vkd.LOCK_MAX_AGE_SEC + 60)
        os.utime(lock, (old, old))
        summary = {}
        self.assertTrue(vkd.acquire_lock(str(lock), summary))
        self.assertIn("age=", summary.get("reclaimed_stale_lock", ""))
        vkd._release_lock(str(lock))

    def test_empty_lock_dir_with_no_holder_file_is_reclaimed(self):
        # The exact Sep-24 shape: makedirs succeeded, the process died before writing the
        # holder file, so the dir exists but is empty. No holder == abandoned == reclaim.
        lock, _root = self._lock()
        os.makedirs(lock)
        summary = {}
        self.assertTrue(vkd.acquire_lock(str(lock), summary))
        self.assertIn("holder-dead", summary.get("reclaimed_stale_lock", ""))
        vkd._release_lock(str(lock))


def _find_dead_pid():
    """Return a pid that is not currently alive (for deterministic reclaim tests)."""
    for candidate in range(999999, 900000, -1):
        try:
            os.kill(candidate, 0)
        except ProcessLookupError:
            return candidate
        except OSError:
            continue
    raise RuntimeError("no dead pid found")

class PairBracketsFixTest(unittest.TestCase):
    def test_post_fix_pair_rejected(self):
        self.assertFalse(vkd.pair_old_precedes_fix("26.6", "26.6.1"))
        self.assertFalse(vkd.pair_old_precedes_fix("26.6", "26.6"))
        self.assertFalse(vkd.pair_old_precedes_fix("27", "27.0"))

    def test_bracketing_pair_accepted(self):
        self.assertTrue(vkd.pair_old_precedes_fix("26.6", "26.5.1"))
        self.assertTrue(vkd.pair_old_precedes_fix("27", "26.6.2"))
        self.assertTrue(vkd.pair_old_precedes_fix("27.2", "27.1"))

    def test_unparseable_fails_closed(self):
        self.assertFalse(vkd.pair_old_precedes_fix("26.6", ""))
        self.assertFalse(vkd.pair_old_precedes_fix("26.6", "abc"))
        self.assertFalse(vkd.pair_old_precedes_fix("", "26.5"))


if __name__ == "__main__":
    unittest.main()


class PerKextFuncDiffAttributionTests(unittest.TestCase):
    """image_covered must trust the per-kext '# XNU-CORE FUNC-DIFF <kext>: ...
    semantic=N' summary line over the noisy ranked_tokens fallback for THAT
    kext. Measured defect: a Sandbox-component CVE row (target image
    com.apple.security.sandbox) was marked 'diffed' from an AppleAVD-centric
    kernelcache pair whose OWN per-kext summary for the sandbox kext read
    'changed=0 ... semantic=0' -- the file said nothing about Sandbox changed,
    but a ranked row elsewhere in the SAME pair (benign codegen churn on an
    unrelated function) still had the short token 'sandbox' in it, and
    image_covered's fallback took that over the file's own structured zero.
    """

    _BODY = (
        "# XNU-CORE FUNC-DIFF com.apple.driver.AppleAVD: anchors=1662 changed=1 bti_noise=0 ambiguous=0 semantic=1\n"
        "XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.driver.AppleAVD\n"
        "+40      188->228   AppleAVD         __ZN18AppleAVDUserClient14externalMethodEjP31IOExternalMethodArgumentsOpaque funcs=1->1\n"
        "# XNU-CORE FUNC-DIFF com.apple.security.sandbox: anchors=910 changed=0 bti_noise=0 ambiguous=0 semantic=0\n"
        "XNU_CORE_FUNC_ANALYZED=1 kext=com.apple.security.sandbox\n"
        "+4       100->104   sandbox          _some_benign_codegen_churn_leaf funcs=1->1\n"
    )

    def test_per_kext_zero_semantic_summary_blocks_a_stray_ranked_token(self):
        delta, ranked = vkd.artifact_signals(self._BODY)
        # The noisy fallback token is present (the ranked row really is in the
        # artifact) -- this is what makes the old behaviour a false positive,
        # not an absence-of-evidence case.
        self.assertIn("sandbox", ranked)
        self.assertFalse(delta["com.apple.security.sandbox"],
                          "the kext's own changed=0/semantic=0 summary must be recorded as an explicit no")
        self.assertFalse(vkd.image_covered("com.apple.security.sandbox", delta, ranked),
                          "an explicit per-kext zero must block the ranked_tokens fallback")

    def test_per_kext_nonzero_semantic_summary_is_still_a_signal(self):
        """Opposite edge: a real semantic>0 summary must attribute, with or without a
        matching ranked row, or the fix would blind every genuine per-kext diff."""
        delta, ranked = vkd.artifact_signals(self._BODY)
        self.assertTrue(delta["com.apple.driver.AppleAVD"])
        self.assertTrue(vkd.image_covered("com.apple.driver.AppleAVD", delta, ranked))

    def test_kext_with_no_func_diff_summary_still_uses_ranked_token_fallback(self):
        """Opposite edge: a kext that never got an explicit per-kext summary line at all
        (e.g. a symbol-free fileset-only pair) must still fall back to ranked_tokens,
        or genuinely unsummarized kexts would lose their only existing signal."""
        delta, ranked = vkd.artifact_signals(
            "+8       1000->1008  apfs           _nx_checkpoint_traverse\n")
        self.assertNotIn("com.apple.filesystems.apfs", delta)
        self.assertTrue(vkd.image_covered("com.apple.filesystems.apfs", delta, ranked))

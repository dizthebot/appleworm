#!/usr/bin/env python3
import importlib.util
import contextlib
import hashlib
import io
import json
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("variant-cache-maintenance.py")


def import_maintenance():
    spec = importlib.util.spec_from_file_location("variant_cache_maintenance_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # Hermetic: never let the dev machine's own build or lab inventory pin a restore image in a test.
    mod.host_build_version = lambda: ""
    mod.tart_base_builds = lambda: set()
    return mod


def write_json(path: Path, data) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data) + "\n")


def write_file(path: Path, data: bytes = b"x") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def dir_bytes(path: Path) -> int:
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


class patched_env:
    def __init__(self, **updates):
        self.updates = updates
        self.old = {}

    def __enter__(self):
        for key, value in self.updates.items():
            self.old[key] = os.environ.get(key)
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def __exit__(self, exc_type, exc, tb):
        for key, value in self.old.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


class VariantCacheMaintenanceTests(unittest.TestCase):
    def test_hash_file_streams_bounded_chunks(self):
        mod = import_maintenance()
        mod.HASH_CHUNK_BYTES = 64 * 1024

        class GuardedReader:
            def __init__(self, data: bytes):
                self.data = data
                self.offset = 0
                self.read_sizes = []

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, size=-1):
                self.read_sizes.append(size)
                if size < 0 or size > mod.HASH_CHUNK_BYTES:
                    raise AssertionError(f"unbounded hash read size={size}")
                chunk = self.data[self.offset:self.offset + size]
                self.offset += len(chunk)
                return chunk

        payload = (b"appleworm-streaming-hash" * 70000) + b"tail"
        reader = GuardedReader(payload)

        class FakePath:
            def open(self, mode):
                self.mode = mode
                return reader

        fake_path = FakePath()
        got = mod.hash_file(fake_path)
        self.assertEqual(got, hashlib.md5(payload).hexdigest())
        self.assertEqual(fake_path.mode, "rb")
        self.assertGreater(len(reader.read_sizes), 2)
        self.assertTrue(all(0 < size <= mod.HASH_CHUNK_BYTES for size in reader.read_sizes))

    def test_dedupe_matches_identical_files_but_rejects_same_size_neighbors(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            identical = b"A" * (1024 * 1024)
            different = b"B" * len(identical)
            write_file(root / "build-a" / "cache", identical)
            write_file(root / "build-b" / "cache", identical)
            write_file(root / "build-c" / "cache", different)

            reclaimed, files = mod.do_dedupe([root], dry_run=True)

            self.assertEqual(files, 1)
            self.assertEqual(reclaimed, len(identical))

    def test_dedupe_skips_live_cache_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            payload = b"A" * (1024 * 1024)
            live_cache = root / "preboot" / "cache"
            extracted_cache = root / "build-b" / "cache"
            write_file(live_cache, payload)
            write_file(extracted_cache, payload)
            linked_cache = root / "build-a" / "cache"
            linked_cache.parent.mkdir(parents=True)
            linked_cache.symlink_to(live_cache)

            reclaimed, files = mod.do_dedupe([root / "build-a", root / "build-b"], dry_run=True)

            self.assertEqual(files, 0)
            self.assertEqual(reclaimed, 0)

    def test_dedupe_roots_respect_requested_platforms(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            for relative in [
                "work/variant-diff",
                "work/variant-kernel",
                "work/dsc-extract",
                "work/variant-diff-ios",
                "work/variant-kernel-ios",
                "work/variant-diff-ipados",
                "work/variant-kernel-ipados",
            ]:
                (root / relative).mkdir(parents=True)

            macos = {path.relative_to(root).as_posix() for path in mod.dedupe_roots(["macos"])}
            ios = {path.relative_to(root).as_posix() for path in mod.dedupe_roots(["ios"])}

            self.assertEqual(macos, {"work/variant-diff", "work/variant-kernel", "work/dsc-extract"})
            self.assertEqual(ios, {"work/variant-diff-ios", "work/variant-kernel-ios"})

    def test_raw_ipsw_roots_derive_owner_home_when_root_launches_reaper(self):
        mod = import_maintenance()
        mod.ROOT = Path("/Users/alice/appleworm")
        with patched_env(HOME="/var/root", APPLEWORM_OWNER_HOME=None):
            self.assertEqual(mod.raw_ipsw_roots("ios"), [Path("/Users/alice/ipsw-ios")])

    def test_raw_ipsw_roots_prefer_configured_owner_home(self):
        mod = import_maintenance()
        mod.ROOT = Path("/opt/appleworm")
        with patched_env(HOME="/var/root", APPLEWORM_OWNER_HOME="/Volumes/APPLEWORM Owner"):
            self.assertEqual(mod.raw_ipsw_roots("macos"), [Path("/Volumes/APPLEWORM Owner/ipsw-macos")])

    def test_dedupe_skips_unchanged_prior_clones(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            payload = b"A" * (1024 * 1024)
            write_file(root / "build-a" / "cache", payload)
            write_file(root / "build-b" / "cache", payload)
            state_path = root / "dedupe-state.json"
            clone_calls = []
            hash_calls = []
            original_hash = mod.hash_file

            def fake_clone(source, destination):
                clone_calls.append((source, destination))
                shutil.copy2(source, destination)

            def counted_hash(path):
                hash_calls.append(path)
                return original_hash(path)

            mod.clonefile = fake_clone
            mod.hash_file = counted_hash

            first_reclaimed, first_files = mod.do_dedupe([root / "build-a", root / "build-b"], False, state_path)
            first_hashes = len(hash_calls)
            second_reclaimed, second_files = mod.do_dedupe([root / "build-a", root / "build-b"], False, state_path)

            self.assertEqual((first_reclaimed, first_files), (len(payload), 1))
            self.assertGreaterEqual(first_hashes, 2)
            self.assertEqual((second_reclaimed, second_files), (0, 0))
            self.assertEqual(len(clone_calls), 1)
            self.assertEqual(len(hash_calls), first_hashes)

            write_file(root / "build-b" / "cache", b"B" * len(payload))
            third_reclaimed, third_files = mod.do_dedupe([root / "build-a", root / "build-b"], False, state_path)

            self.assertEqual((third_reclaimed, third_files), (0, 0))
            self.assertGreater(len(hash_calls), first_hashes)
            self.assertEqual(json.loads(state_path.read_text())["clones"], {})

    def test_dedupe_state_is_scoped_by_platform_set(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root

            self.assertEqual(
                mod.dedupe_state_path(["macos"]),
                root / "work" / "variant-cache-dedupe-state-macos.json",
            )
            self.assertEqual(
                mod.dedupe_state_path(["ios", "ipados"]),
                root / "work" / "variant-cache-dedupe-state-ios-ipados.json",
            )
            self.assertEqual(
                mod.dedupe_state_path(["ipados", "ios"]),
                root / "work" / "variant-cache-dedupe-state-ios-ipados.json",
            )

    def test_retention_uses_actual_platform_roots(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root

            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "26.5.2", "build": "25F84"},
                {"version": "26.5.1", "build": "25F80"},
            ])
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [
                {"version": "26.6", "build": "23G71"},
            ])

            keep_macos_cache = root / "work" / "variant-diff" / "old" / "25F84__MacOS" / "dyld_shared_cache_arm64e"
            drop_macos_cache = root / "work" / "variant-diff" / "new" / "25E253__MacOS" / "dyld_shared_cache_arm64e"
            keep_macos_sibling = root / "work" / "variant-diff" / "dsc_25F84" / "25F84__Mac14,2" / "dyld_shared_cache_arm64e"
            drop_macos_sibling = root / "work" / "variant-diff" / "old_25G76" / "25G76__MacOS" / "dyld_shared_cache_arm64e"
            wrong_legacy_root = root / "work" / "variant-diff" / "macos" / "old" / "25D999__MacOS" / "dyld_shared_cache_arm64e"
            keep_ios_cache = root / "work" / "variant-diff-ios" / "old" / "23G71__iPhone17,1" / "dyld_shared_cache_arm64e"
            drop_ios_cache = root / "work" / "variant-diff-ios" / "new" / "23E246__iPhone17,1" / "dyld_shared_cache_arm64e"
            keep_macos_kernel = root / "work" / "variant-kernel" / "25F84" / "kernelcache.release.test"
            drop_macos_kernel = root / "work" / "variant-kernel" / "25E253" / "kernelcache.release.test"
            keep_ios_kernel = root / "work" / "variant-kernel-ios" / "23G71" / "kernelcache.release.test"
            drop_ios_kernel = root / "work" / "variant-kernel-ios" / "23E246" / "kernelcache.release.test"
            for path in [
                keep_macos_cache,
                drop_macos_cache,
                keep_macos_sibling,
                drop_macos_sibling,
                wrong_legacy_root,
                keep_ios_cache,
                drop_ios_cache,
                keep_macos_kernel,
                drop_macos_kernel,
                keep_ios_kernel,
                drop_ios_kernel,
            ]:
                write_file(path)

            roots = {p.relative_to(root).as_posix() for p in mod.retention_roots("macos")}
            self.assertEqual(roots, {"work/variant-diff", "work/variant-kernel"})

            freed = mod.do_retention(["macos", "ios"], dry_run=False)
            self.assertGreater(freed, 0)

            self.assertTrue(keep_macos_cache.exists())
            self.assertFalse(drop_macos_cache.exists())
            self.assertTrue(keep_macos_sibling.exists())
            self.assertFalse(drop_macos_sibling.exists())
            self.assertTrue(wrong_legacy_root.exists())
            self.assertTrue(keep_ios_cache.exists())
            self.assertFalse(drop_ios_cache.exists())
            self.assertTrue(keep_macos_kernel.exists())
            self.assertFalse(drop_macos_kernel.exists())
            self.assertTrue(keep_ios_kernel.exists())
            self.assertFalse(drop_ios_kernel.exists())

    def test_raw_mobile_ipsw_kept_until_kernelcache_is_durable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-ios"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "ios" else []
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [
                {"version": "26.6", "build": "23G71"},
            ])
            raw = ipsw_root / "26.6" / "iPhone17,1_26.6_23G71_Restore.ipsw"
            write_file(raw, b"raw-ipsw")
            extracted = root / "work" / "variant-diff-ios" / "old" / "23G71__iPhone17,1"
            write_file(extracted / "dyld_shared_cache_arm64e", b"dyld")
            write_file(extracted / "components" / "usr" / "libexec" / "target", b"component")

            freed = mod.do_raw_ipsw_retention(["ios"], dry_run=False)

            self.assertEqual(freed, 0)
            self.assertTrue(raw.exists())

    def test_raw_mobile_ipsw_pruned_after_durable_variant_inputs(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-ios"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "ios" else []
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [
                {"version": "26.6", "build": "23G71"},
            ])
            raw = ipsw_root / "26.6" / "iPhone17,1_26.6_23G71_Restore.ipsw"
            write_file(raw, b"raw-ipsw")
            extracted = root / "work" / "variant-diff-ios" / "old" / "23G71__iPhone17,1"
            write_file(extracted / "dyld_shared_cache_arm64e", b"dyld")
            write_file(extracted / "components" / "usr" / "libexec" / "target", b"component")
            write_file(root / "work" / "variant-kernel-ios" / "23G71" / "kernelcache.release.iphone", b"kernel")

            freed = mod.do_raw_ipsw_retention(["ios"], dry_run=False)

            self.assertEqual(freed, len(b"raw-ipsw"))
            self.assertFalse(raw.exists())

    def test_raw_ipados_ipsw_kept_when_kernelcache_is_iphone_artifact(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-ipados"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "ipados" else []
            write_json(root / "data" / "intel" / "ipados_variant_targets.json", [
                {"version": "26.5", "build": "23F77"},
            ])
            raw = ipsw_root / "26.5" / "iPad16,6_26.5_23F77_Restore.ipsw"
            write_file(raw, b"raw-ipsw")
            extracted = root / "work" / "variant-diff-ipados" / "old" / "23F77__iPad16,6"
            write_file(extracted / "dyld_shared_cache_arm64e", b"dyld")
            write_file(extracted / "components" / "usr" / "libexec" / "target", b"component")
            wrong_kernel = (
                root / "work" / "variant-kernel-ipados" / "23F77" /
                "23F77__iPhone17,1" / "kernelcache.release.iPhone17,1"
            )
            write_file(wrong_kernel, b"iphone-kernel")

            freed = mod.do_raw_ipsw_retention(["ipados"], dry_run=False)

            self.assertEqual(freed, 0)
            self.assertTrue(raw.exists())
            self.assertFalse(mod.build_has_durable_kernelcache("ipados", "23F77"))

    def test_raw_ipsw_kept_while_variant_demand_still_missing_components(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-macos"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "macos" else []
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "27.0", "build": "26A428"},
            ])
            raw = ipsw_root / "27.0" / "UniversalMac_27.0_26A428_Restore.ipsw"
            write_file(raw, b"raw-ipsw")
            extracted = root / "work" / "variant-diff" / "new" / "26A428__MacOS"
            write_file(extracted / "dyld_shared_cache_arm64e", b"dyld")
            write_file(extracted / "components" / "usr" / "libexec" / "some-other-component", b"component")
            write_file(root / "work" / "variant-kernel" / "26A428" / "kernelcache.release.mac", b"kernel")
            demand = {
                "missing_builds": [
                    {
                        "build": "26A428",
                        "rows": 67,
                        "max_priority": 135,
                        "required_inputs": ["components"],
                    },
                ],
            }

            freed = mod.do_raw_ipsw_retention(["macos"], dry_run=False, demand=demand)

            self.assertEqual(freed, 0)
            self.assertTrue(raw.exists())

    def test_pressure_prune_deletes_durable_raw_ipsws(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-macos"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "macos" else []
            mod.current_free_bytes = lambda _root: 0
            mod.load_variant_demand = lambda: {"staged_builds": [], "missing_builds": []}
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "26.6.2", "build": "25G83"},
            ])
            raw = ipsw_root / "26.6.2" / "UniversalMac_26.6.2_25G83_Restore.ipsw"
            write_file(raw, b"raw-ipsw-pressure")
            extracted = root / "work" / "variant-diff" / "new" / "25G83__MacOS"
            write_file(extracted / "dyld_shared_cache_arm64e", b"dyld")
            write_file(extracted / "components" / "System" / "Library" / "target", b"component")
            write_file(extracted / "components" / ".app_bundles_extracted.test", b"done")
            write_file(root / "work" / "variant-kernel" / "25G83" / "kernelcache.release.mac", b"kernel")

            freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1 / (1024 ** 3))

            self.assertEqual(freed, len(b"raw-ipsw-pressure"))
            self.assertFalse(raw.exists())

    def test_pressure_prune_reports_protected_raw_ipsw_debt(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-macos"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "macos" else []
            mod.current_free_bytes = lambda _root: 0
            mod.load_variant_demand = lambda: {
                "staged_builds": [],
                "missing_builds": [
                    {"build": "25G83", "max_priority": 135, "rows": 99},
                ],
            }
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "26.6.2", "build": "25G83"},
            ])
            raw = ipsw_root / "26.6.2" / "UniversalMac_26.6.2_25G83_Restore.ipsw"
            write_file(raw, b"raw-ipsw-pressure")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                freed = mod.do_pressure_prune(["macos"], dry_run=True, floor_gb=1 / (1024 ** 3))

            self.assertEqual(freed, 0)
            self.assertIn("protected current-demand raw IPSWs", out.getvalue())
            self.assertIn("missing=dyld-components+kernelcache", out.getvalue())
            self.assertIn("priority=135 rows=99", out.getvalue())

    def test_pressure_prune_keeps_active_no_demand_raw_until_components_durable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-ios"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "ios" else []
            mod.current_free_bytes = lambda _root: 0
            mod.load_variant_demand = lambda: {"staged_builds": [], "missing_builds": []}
            mod.kernelcache_looks_staged = lambda _path, _platform="": True
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [
                {"version": "26.4", "build": "23E246"},
            ])
            raw = ipsw_root / "26.4" / "iPhone17,1_26.4_23E246_Restore.ipsw"
            write_file(raw, b"raw-ipsw-pressure")
            write_file(root / "work" / "variant-kernel-ios" / "23E246" / "kernelcache.release.iPhone17,1", b"kernel")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                freed = mod.do_pressure_prune(["ios"], dry_run=False, floor_gb=1 / (1024 ** 3))

            self.assertGreaterEqual(freed, 0)
            self.assertTrue(raw.exists())
            self.assertIn("protected current-demand raw IPSWs", out.getvalue())
            self.assertIn("missing=dyld-components", out.getvalue())
            self.assertNotIn("active-no-current-demand-pressure build=23E246", out.getvalue())

    def test_pressure_prune_keeps_raw_until_all_cache_roles_have_components(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-ios"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "ios" else []
            mod.current_free_bytes = lambda _root: 0
            mod.load_variant_demand = lambda: {"staged_builds": [], "missing_builds": []}
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [
                {"version": "26.4", "build": "23E246"},
            ])
            raw = ipsw_root / "26.4" / "iPhone17,1_26.4_23E246_Restore.ipsw"
            write_file(raw, b"raw-ipsw-pressure")
            write_file(root / "work" / "variant-kernel-ios" / "23E246" / "kernelcache.release.iPhone17,1", b"kernel")
            complete = root / "work" / "variant-diff-ios" / "old" / "23E246__iPhone17,1"
            stale_role = root / "work" / "variant-diff-ios" / "new" / "23E246__iPhone17,1"
            write_file(complete / "dyld_shared_cache_arm64e", b"dyld")
            write_file(complete / "components" / "usr" / "libexec" / "target", b"component")
            write_file(stale_role / "dyld_shared_cache_arm64e", b"dyld")

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                freed = mod.do_pressure_prune(["ios"], dry_run=False, floor_gb=1 / (1024 ** 3))

            self.assertEqual(freed, 0)
            self.assertTrue(raw.exists())
            self.assertIn("protected current-demand raw IPSWs", out.getvalue())
            self.assertIn("missing=dyld-components", out.getvalue())
            self.assertNotIn("active-no-current-demand-pressure build=23E246", out.getvalue())

    def test_pressure_prune_evicts_lower_priority_current_demand_raw_ipsws_after_dyld_and_kernel(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-macos"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "macos" else []
            mod.current_free_bytes = lambda _root: 0
            mod.load_variant_demand = lambda: {
                "staged_builds": None,
                "missing_builds": [
                    {"build": "25G83", "max_priority": 135, "rows": 99},
                    {"build": "25G72", "max_priority": 125, "rows": 64},
                    {"build": "25E253", "max_priority": 80, "rows": 10},
                ],
            }
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "26.6.2", "build": "25G83"},
                {"version": "26.6", "build": "25G72"},
                {"version": "26.4.1", "build": "25E253"},
                {"version": "26.4", "build": "25E100"},
            ])
            high = ipsw_root / "26.6.2" / "UniversalMac_26.6.2_25G83_Restore.ipsw"
            mid = ipsw_root / "26.6" / "UniversalMac_26.6_25G72_Restore.ipsw"
            low = ipsw_root / "26.4.1" / "UniversalMac_26.4.1_25E253_Restore.ipsw"
            no_demand = ipsw_root / "26.4" / "UniversalMac_26.4_25E100_Restore.ipsw"
            write_file(high, b"h" * 8)
            write_file(mid, b"m" * 8)
            write_file(low, b"l" * 8)
            write_file(no_demand, b"n" * 8)
            for build in ["25G83", "25G72", "25E253", "25E100"]:
                extracted = root / "work" / "variant-diff" / "new" / f"{build}__MacOS"
                write_file(extracted / "dyld_shared_cache_arm64e", b"dyld")
                write_file(extracted / "components" / "usr" / "libexec" / "target", b"component")
                write_file(extracted / "components" / ".app_bundles_extracted.test", b"done")
                write_file(root / "work" / "variant-kernel" / build / "kernelcache.release.mac", b"kernel")

            freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=16 / (1024 ** 3))

            self.assertEqual(freed, 16)
            self.assertTrue(high.exists())
            self.assertTrue(mid.exists())
            self.assertFalse(low.exists())
            self.assertFalse(no_demand.exists())

    def test_pressure_prune_protects_current_demand_partial_caches(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            mod.raw_ipsw_roots = lambda _platform: []
            mod.load_variant_demand = lambda: {
                "staged_builds": ["25F80"],
                "missing_builds": [
                    {"build": "25F84", "max_priority": 120, "rows": 90},
                    {"build": "25E253", "max_priority": 80, "rows": 10},
                ],
            }
            mod.current_free_bytes = lambda _root: 0

            staged = root / "work" / "variant-diff" / "old" / "25F80__MacOS" / "cache"
            high = root / "work" / "variant-diff" / "old" / "25F84__MacOS" / "cache"
            low = root / "work" / "variant-diff" / "new" / "25E253__MacOS" / "cache"
            absent = root / "work" / "variant-diff" / "new" / "26B5101f__Mac14,5" / "cache"
            write_file(staged, b"s" * 8)
            write_file(high, b"h" * 8)
            write_file(low, b"l" * 4)
            write_file(absent, b"a" * 10)

            freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=12 / (1024 ** 3))

            self.assertEqual(freed, 10)
            self.assertTrue(staged.exists())
            self.assertTrue(high.exists())
            self.assertTrue(low.exists())
            self.assertFalse(absent.exists())

    def test_pressure_prune_reclaims_reconstructable_incomplete_current_demand_cache(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-macos"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "macos" else []
            mod.load_variant_demand = lambda: {
                "staged_builds": [],
                "missing_builds": [
                    {"build": "25G83", "max_priority": 135, "rows": 99},
                ],
            }
            mod.current_free_bytes = lambda _root: 0

            raw = ipsw_root / "26.6.2" / "UniversalMac_26.6.2_25G83_Restore.ipsw"
            partial = root / "work" / "variant-diff" / "old" / "25G83__MacOS" / "dyld_shared_cache_arm64e.01"
            complete = root / "work" / "variant-diff" / "new" / "25G83__MacOS" / "dyld_shared_cache_arm64e"
            write_file(raw, b"raw-ipsw")
            write_file(partial, b"partial-dyld")
            write_file(complete, b"complete-dyld")

            freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1 / (1024 ** 3))

            self.assertEqual(freed, len(b"partial-dyld"))
            self.assertFalse(partial.exists())
            self.assertTrue(complete.exists())
            self.assertTrue(raw.exists())

    def test_pressure_prune_keeps_staged_current_demand_kernelcache(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-macos"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "macos" else []
            mod.load_variant_demand = lambda: {
                "staged_builds": [],
                "missing_builds": [
                    {"build": "25G83", "max_priority": 135, "rows": 99},
                    {"build": "25G72", "max_priority": 125, "rows": 10},
                ],
            }
            mod.current_free_bytes = lambda _root: 0

            write_file(ipsw_root / "26.6.2" / "UniversalMac_26.6.2_25G83_Restore.ipsw", b"raw-ipsw")
            write_file(ipsw_root / "26.6" / "UniversalMac_26.6_25G72_Restore.ipsw", b"raw-ipsw")
            staged_kc = root / "work" / "variant-kernel" / "25G83" / "25G83__MacOS" / "kernelcache.release.Mac14,5"
            partial_kc = root / "work" / "variant-kernel" / "25G72" / "25G72__MacOS" / "partial.tmp"
            write_file(staged_kc, b"kernelcache-bytes")
            write_file(partial_kc, b"junk")

            freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)

            self.assertTrue(staged_kc.exists())
            self.assertFalse(partial_kc.exists())
            self.assertEqual(freed, len(b"junk"))

    def test_pressure_prune_keeps_active_no_demand_kernelcache(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            mod.ROOT = root
            ipsw_root = root / "ipsw-ios"
            mod.raw_ipsw_roots = lambda platform: [ipsw_root] if platform == "ios" else []
            mod.load_variant_demand = lambda: {"staged_builds": [], "missing_builds": []}
            mod.current_free_bytes = lambda _root: 0
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [
                {"version": "26.4", "build": "23E246"},
            ])
            keep = root / "work" / "variant-kernel-ios" / "23E246" / "kernelcache.release.iPhone17,1"
            drop = root / "work" / "variant-kernel-ios" / "23D999" / "kernelcache.release.iPhone17,1"
            write_file(keep, b"active-kernel")
            write_file(drop, b"stale-kernel")

            freed = mod.do_pressure_prune(["ios"], dry_run=False, floor_gb=1 / (1024 ** 3))

            self.assertEqual(freed, len(b"stale-kernel"))
            self.assertTrue(keep.exists())
            self.assertFalse(drop.exists())

    def _cold_policy_module(self, root, *, pairs=(), statuses=None, derived=(), missing=(), staged=(),
                            host="26A434", tart=(), store=True):
        """Hermetic pressure-prune module: typed demand report plus persisted pairs/matrix statuses, no appleworm-mem."""
        import sqlite3

        mod = import_maintenance()
        mod.ROOT = root
        mod.raw_ipsw_roots = lambda platform: [root / "ipsw-macos"] if platform == "macos" else []
        mod.current_free_bytes = lambda _root: 0
        mod.host_build_version = lambda: host
        mod.tart_base_builds = lambda: set(tart)
        mod.load_variant_demand = lambda: {
            "staged_builds": list(staged),
            "derived_pairs": [{"lead_key": lead, "old_build": old, "new_build": new} for lead, old, new in derived],
            "missing_builds": [
                {"build": build, "max_priority": 100, "rows": 1, "lead_keys": leads} for build, leads in missing
            ],
        }
        db = root / "data" / "intel" / "cve.db"
        db.parent.mkdir(parents=True, exist_ok=True)
        if db.exists():
            db.unlink()
        if store:
            con = sqlite3.connect(db)
            con.execute("CREATE TABLE apple_cve_variant_demand (lead_key TEXT PRIMARY KEY, old_build TEXT, new_build TEXT)")
            con.execute("CREATE TABLE apple_cve_matrix (lead_key TEXT, status TEXT)")
            con.executemany("INSERT INTO apple_cve_variant_demand VALUES (?, ?, ?)", list(pairs))
            con.executemany("INSERT INTO apple_cve_matrix VALUES (?, ?)", list((statuses or {}).items()))
            con.commit()
            con.close()
        return mod

    def _stage_build_dir(self, root, side, build, payload=b"d" * 8, *, old=True, complete=True):
        """A staged cache copy: payload + provenance sidecar + components + app-bundle marker (7 extra bytes)."""
        directory = root / "work" / "variant-diff" / side / f"{build}__Mac14,5"
        write_file(directory / "dyld_shared_cache_arm64e", payload)
        if complete:
            write_file(directory / "dyld_shared_cache_arm64e.appleworm-provenance.json", b"{}")
            write_file(directory / "components" / "usr" / "libexec" / "x", b"c")
            write_file(directory / "components" / ".app_bundles_extracted.t", b"done")
        if old:
            stamp = time.time() - 10 * 24 * 3600
            for path in [directory, *directory.rglob("*")]:
                os.utime(path, (stamp, stamp))
        return directory

    def test_pressure_prune_reclaims_cold_builds_when_every_build_is_staged(self):
        # Observed on the runtime host: every cached build is in staged_builds and nearly every one is named by a
        # parked row, so the legacy rule protected all of it and pressure prune reclaimed 0 bytes at 98% disk.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "26.5", "build": "25F71"},
            ])
            parked = self._stage_build_dir(root, "old", "25E246", b"a" * 8)  # only a deferred row names it
            unreferenced = self._stage_build_dir(root, "old", "24G90", b"u" * 6)  # nothing names it
            host_build = self._stage_build_dir(root, "old", "25F71", b"h" * 8)  # live host build
            open_demand = self._stage_build_dir(root, "old", "25G72", b"o" * 8)  # named by a needs-diff pair
            newest = [self._stage_build_dir(root, "new", b, b"n" * 8) for b in ("25E253", "25F84", "25G229", "24G830")]
            # Cold builds are absent from demand: a staged/missing/derived build is still needed (2026-10-17 incident).
            staged = ["25F71", "25G72", "25E253", "25F84", "25G229", "24G830"]
            mod = self._cold_policy_module(
                root,
                host="25F71",
                pairs=[("lead-parked", "25E246", "25E253"), ("lead-open", "25G72", "25G229")],
                statuses={"lead-parked": "deferred", "lead-open": "needs-diff"},
                staged=staged,
            )
            expected = dir_bytes(parked) + dir_bytes(unreferenced)

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)

            self.assertEqual(freed, expected)
            self.assertFalse(parked.exists())
            self.assertFalse(unreferenced.exists())
            for survivor in [host_build, open_demand, *newest]:
                self.assertTrue(survivor.exists(), survivor)
            log = out.getvalue()
            self.assertIn("cold-no-open-demand parked-rows-only", log)
            self.assertLess(log.index("24G90__"), log.index("25E246__"))  # unreferenced is evicted before parked

    def _stage_device_dir(self, root, platform, side, build, payload=b"i" * 8):
        directory = root / "work" / f"variant-diff-{platform}" / side / f"{build}__iPhone17,1"
        write_file(directory / "dyld_shared_cache_arm64e", payload)
        stamp = time.time() - 10 * 24 * 3600
        for path in [directory, *directory.rglob("*")]:
            os.utime(path, (stamp, stamp))
        return directory

    def test_pressure_prune_without_targets_manifest_protects_only_newest_build_per_major(self):
        # 2026-12-14: no iOS/iPadOS targets producer exists, so <platform>_variant_targets.json is absent. Keying the
        # anchor by point-release train (23D/23E/23F/23G) made every resident iOS 26.x cache "newest of its train", so
        # ~120 GB with no typed demand stayed protected while demanded macOS victim builds sat below the disk floor.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cold = [self._stage_device_dir(root, "ios", "old", b) for b in ("23D8133", "23E254", "23F84")]
            anchor = self._stage_device_dir(root, "ios", "new", "23G71")
            expected = sum(dir_bytes(d) for d in cold)
            mod = self._cold_policy_module(root, host="26C5056A")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                freed = mod.do_pressure_prune(["ios"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, expected)
            for directory in cold:
                self.assertFalse(directory.exists(), directory)
            self.assertTrue(anchor.exists())

    def test_pressure_prune_with_targets_manifest_keeps_per_train_anchors(self):
        # Control: a readable manifest is the coverage contract, so the per-train anchors stay protected.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "ios_variant_targets.json", [{"version": "26.6", "build": "23G71"}])
            kept = [self._stage_device_dir(root, "ios", "old", b) for b in ("23D8133", "23E254", "23F84")]
            kept.append(self._stage_device_dir(root, "ios", "new", "23G71"))
            mod = self._cold_policy_module(root, host="26C5056A")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                freed = mod.do_pressure_prune(["ios"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, 0)
            for directory in kept:
                self.assertTrue(directory.exists(), directory)

    def test_pressure_prune_stops_at_floor_plus_margin_and_evicts_oldest_diff_use_first(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": "24G830"}])
            builds = ["24G90", "24G419", "24G517", "24G720"]
            dirs = {b: self._stage_build_dir(root, "old", b, b"x" * 43) for b in builds}  # 50 bytes each
            newest = self._stage_build_dir(root, "new", "24G830", b"n" * 43)
            for age_days, build in zip((40, 30, 20, 10), builds):
                write_json(root / "work" / "variant-diff" / "coverage" / f"{build}__24G830.json", {
                    "old_build": build,
                    "new_build": "24G830",
                    "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - age_days * 86400)),
                })
            mod = self._cold_policy_module(root, staged=["24G830"])  # cold builds carry no open demand
            mod.PRESSURE_MARGIN_UNIT_BYTES = 1  # byte-sized floor here; production rounds the margin to whole GiB
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=100 / (1024 ** 3))

            # floor 100 B + 10% margin = 110 B: three 50 B evictions reach it, the most recently used build stays.
            self.assertEqual(freed, 150)
            self.assertEqual([b for b in builds if dirs[b].exists()], ["24G720"])
            self.assertTrue(newest.exists())

    def test_pressure_prune_keeps_fresh_partner_and_legacy_protection_without_typed_store(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": "25E246"}])
            fresh = self._stage_build_dir(root, "old", "25E246", b"f" * 8, old=False)  # extracted moments ago
            partner = self._stage_build_dir(root, "old", "25F71", b"p" * 8)  # waits on the missing 25G83
            self._stage_build_dir(root, "new", "25E253", b"n" * 8)  # newest of 25E
            self._stage_build_dir(root, "new", "25F80", b"n" * 8)  # newest of 25F
            resident = ["25E246", "25E253", "25F71", "25F80"]
            mod = self._cold_policy_module(
                root,
                pairs=[("lead-wait", "25F71", "25G83")],
                statuses={"lead-wait": "deferred"},
                missing=[("25G83", ["lead-wait"])],
                staged=resident,
            )
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, 0)
            self.assertTrue(fresh.exists())  # written inside the grace window
            self.assertTrue(partner.exists())  # resident side of a pair whose other side is a missing demand

            # Typed store unreadable: keep the legacy staged-build protection rather than guess.
            mod = self._cold_policy_module(root, staged=resident, store=False)
            self.assertIsNone(mod.open_demand_model(mod.load_variant_demand()))
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, 0)
            self.assertTrue(fresh.exists() and partner.exists())

    def test_open_demand_model_uses_typed_row_status_only(self):
        with tempfile.TemporaryDirectory() as td:
            mod = self._cold_policy_module(
                Path(td),
                pairs=[("a", "25A354", "25B78"), ("b", "25C56", "25D125"), ("c", "25E246", "25E253"), ("orphan", "25F71", "25F80")],
                statuses={"a": "needs-diff", "b": "covered", "c": "deferred"},
                derived=[("d", "25G72", "25G83")],
            )
            model = mod.open_demand_model(mod.load_variant_demand())
            # covered/deferred rows protect nothing; a pair whose matrix row is missing fails open.
            self.assertEqual(model["open"], {"25A354", "25B78", "25F71", "25F80", "25G72", "25G83"})
            self.assertEqual(model["referenced"], model["open"] | {"25C56", "25D125", "25E246", "25E253"})

    def test_pressure_prune_collapses_redundant_old_new_copy_of_an_open_build(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": "25G72"}])
            keep = self._stage_build_dir(root, "new", "25G72", b"k" * 8)
            extra = self._stage_build_dir(root, "old", "25G72", b"e" * 8)
            mod = self._cold_policy_module(
                root, pairs=[("lead-open", "25G72", "25G83")], statuses={"lead-open": "needs-diff"}, staged=["25G72"],
            )
            expected = dir_bytes(extra)
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, expected)
            self.assertTrue(keep.exists())
            self.assertFalse(extra.exists())

    def test_tart_base_builds_parses_live_tart_list_ignoring_clones(self):
        # tart_base_builds() derives base builds from live `tart list` (SSOT, no config drift);
        # regression guard for the parse that replaced the config-bases read.
        spec = importlib.util.spec_from_file_location("vcm_tartparse", SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)  # real tart_base_builds, not the import_maintenance() stub
        mod.shutil.which = lambda _name: "/usr/local/bin/tart"
        listing = (
            "Source Name                        Disk Size State\n"
            "local  macos-27.3-26c5056a-sipon    100  31   stopped\n"
            "local  macos-27.3-26c5056a-sipoff   100  31   stopped\n"
            "local  macos-26.5-25f71-sipon       100  31   stopped\n"
            "local  avhs-vm-93454                50   12   running\n"
        )
        mod.subprocess.check_output = lambda *a, **k: listing
        self.assertEqual(mod.tart_base_builds(), {"26C5056A", "25F71"})
        def boom(*a, **k):
            raise RuntimeError("tart list failed")
        mod.subprocess.check_output = boom
        self.assertEqual(mod.tart_base_builds(), set())  # fail-safe: reclaim nothing by base

    def test_pressure_prune_reclaims_extracted_and_tart_base_raw_ipsw_and_pins_only_host(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ipsw_root = root / "ipsw-macos"
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [
                {"version": "26.6", "build": "25G72"}, {"version": "27.2", "build": "26B5101F"},
                {"version": "27.0.1", "build": "26A434"},
            ])
            extracted = ipsw_root / "26.6" / "UniversalMac_26.6_25G72_Restore.ipsw"
            tart_base = ipsw_root / "27.2" / "UniversalMac_27.2_26B5101F_Restore.ipsw"
            host_image = ipsw_root / "27.0.1" / "UniversalMac_27.0.1_26A434_Restore.ipsw"
            for path in (extracted, tart_base, host_image):
                write_file(path, b"i" * 20)
            # 25G72 is extracted twice: a complete copy plus a half-extracted old/ copy that keeps the raw IPSW pinned.
            self._stage_build_dir(root, "new", "25G72", b"c" * 8)
            half = self._stage_build_dir(root, "old", "25G72", b"h" * 8, complete=False)
            for build in ("26B5101F", "26A434"):
                self._stage_build_dir(root, "new", build, b"c" * 8)
            for build in ("25G72", "26B5101F", "26A434"):
                write_file(root / "work" / "variant-kernel" / build / "kernelcache.release.mac", b"kernel")
            mod = self._cold_policy_module(root, staged=["25G72", "26B5101F", "26A434"], tart=["26B5101F"])

            with contextlib.redirect_stdout(io.StringIO()):
                planned = mod.do_pressure_prune(["macos"], dry_run=True, floor_gb=1.0)
            self.assertTrue(extracted.exists() and half.exists())  # dry run deletes nothing
            self.assertEqual(planned, 40 + dir_bytes(half))  # +20: the Tart-base build's raw IPSW is now redundant

            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, planned)  # the dry run predicts the real run exactly
            self.assertFalse(extracted.exists())  # fully extracted, no open demand, no Tart base needs it
            self.assertFalse(half.exists())
            self.assertFalse(tart_base.exists())  # base exists -> raw IPSW redundant, re-downloadable (reclaimed)
            self.assertTrue(host_image.exists())  # live host build

    def test_pressure_prune_counts_apfs_clone_shared_bytes_once(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": "24G830"}])
            canonical_dir = self._stage_build_dir(root, "old", "24G90", b"s" * 8)
            clone_dir = self._stage_build_dir(root, "old", "24G419", b"s" * 8)
            self._stage_build_dir(root, "new", "24G830", b"n" * 8)  # newest of 24G, so only the two others are cold
            mod = self._cold_policy_module(root, staged=["24G830"])  # cold builds carry no open demand
            canonical = canonical_dir / "dyld_shared_cache_arm64e"
            target = clone_dir / "dyld_shared_cache_arm64e"
            write_json(root / "work" / "variant-cache-dedupe-state-macos.json", {
                "version": mod.DEDUPE_STATE_VERSION,
                "clones": {str(target): {
                    "canonical": str(canonical),
                    "canonical_identity": mod.file_identity(canonical),
                    "target_identity": mod.file_identity(target),
                }},
            })
            expected = dir_bytes(canonical_dir) + dir_bytes(clone_dir) - canonical.stat().st_size
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, expected)  # the shared 8 bytes are returned once, by whichever dir goes last
            self.assertFalse(canonical_dir.exists() or clone_dir.exists())

    def test_pressure_prune_protects_every_demand_build_and_over_cap_intent_sides(self):
        # 2026-10-17 22:00 runtime incident: 2202df2b evicted builds still named by open demand rows
        # (26A428/26A5425a ...) and both sides of a queued over-cap intent, forcing restage thrash.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": "26B5112A"}])
            staged_only = self._stage_build_dir(root, "old", "25A354", b"s" * 8)  # staged demand, parked matrix row
            derived_only = self._stage_build_dir(root, "old", "25B78", b"d" * 8)  # named only by a derived pair
            intent_old = self._stage_build_dir(root, "old", "26A5425A", b"i" * 8)  # over-cap intent sides
            intent_new = self._stage_build_dir(root, "old", "26A428", b"j" * 8)
            cold = self._stage_build_dir(root, "old", "26A5421A", b"c" * 8)  # nothing needs it
            self._stage_build_dir(root, "new", "26B5112A", b"n" * 8)
            mod = self._cold_policy_module(
                root,
                pairs=[("parked", "25A354", "25C56")],
                statuses={"parked": "diffed"},
                derived=[("derived-lead", "25B78", "25C56")],
                staged=["25A354", "26B5112A"],
            )
            write_json(root / "work" / "variant-diff" / "over-cap-intents.jsonl", {
                "artifact": "work/variant-diff/leads/26A5425A__26A428__arm64e__ca8752d5.json", "lead": "x",
            })
            expected = dir_bytes(cold)
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, expected)
            self.assertFalse(cold.exists())
            for survivor in (staged_only, derived_only, intent_old, intent_new):
                self.assertTrue(survivor.exists(), survivor)

    def test_pressure_prune_keeps_last_five_manifest_targets_but_evicts_older_cold(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            builds = ["26B5112A", "26B5101F", "26A434", "26A428", "26A5425A", "26A5421A"]
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": b} for b in builds])
            dirs = {b: self._stage_build_dir(root, "old", b, b"x" * 8) for b in builds}
            mod = self._cold_policy_module(root, host="")
            expected = dir_bytes(dirs["26A5421A"])
            with contextlib.redirect_stdout(io.StringIO()):
                freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
            self.assertEqual(freed, expected)
            self.assertEqual([b for b in builds if not dirs[b].exists()], ["26A5421A"])

    def test_pressure_prune_refuses_to_evict_when_demand_report_unreadable(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            write_json(root / "data" / "intel" / "macos_variant_targets.json", [{"version": "x", "build": "26B5112A"}])
            cold = self._stage_build_dir(root, "old", "26A5421A", b"c" * 8)
            mod = self._cold_policy_module(root)
            for unreadable in ({}, {"staged_builds": [], "missing_builds": [], "manifest_readable": False}):
                mod.load_variant_demand = lambda payload=unreadable: payload
                with contextlib.redirect_stdout(io.StringIO()):
                    freed = mod.do_pressure_prune(["macos"], dry_run=False, floor_gb=1.0)
                self.assertEqual(freed, 0)
                self.assertTrue(cold.exists())

    def test_remove_tree_claimed_renames_before_rmtree(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            mod = import_maintenance()
            victim = root / "work" / "variant-diff" / "old" / "25F84__MacOS"
            write_file(victim / "cache", b"x")
            seen = []
            original_rmtree = mod.shutil.rmtree

            def fake_rmtree(path, *args, **kwargs):
                seen.append(Path(path))
                self.assertTrue(Path(path).name.startswith(".reap-25F84__MacOS."))
                original_rmtree(path, *args, **kwargs)
                write_file(victim / "cache", b"new")

            try:
                mod.shutil.rmtree = fake_rmtree
                self.assertTrue(mod.remove_tree_claimed(victim))
                self.assertEqual(len(seen), 1)
                self.assertTrue(victim.exists())
            finally:
                mod.shutil.rmtree = original_rmtree


if __name__ == "__main__":
    unittest.main()

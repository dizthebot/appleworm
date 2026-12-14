#!/usr/bin/env python3
import contextlib
import errno
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock
from pathlib import Path


SIP_OFF = "macos-26.5-25f71-sipoff"
SIP_ON = "macos-26.5-25f71-sipon"
SCRIPT = Path(__file__).with_name("host_reaper.py")
ROOT = SCRIPT.parent.parent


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


def import_host_reaper(name):
    spec = importlib.util.spec_from_file_location(name, SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def build_tree(base, config_text=None):
    root = Path(base) / "appleworm"
    home = Path(base) / "home"
    (root / "bin").mkdir(parents=True)
    (root / "config").mkdir(parents=True)
    (root / "data" / "intel").mkdir(parents=True)
    (root / "logs").mkdir(parents=True)
    (root / "work").mkdir(parents=True)
    home.mkdir()

    config = root / "config" / "lab-resources.yaml"
    if config_text is None:
        config_text = f"""
version: 1
tart:
  clone_prefix: appleworm-vm
  sip_off_base: {SIP_OFF}
  sip_on_base: {SIP_ON}
  protected_bases:
    - {SIP_OFF}
    - {SIP_ON}
host_reaper:
  reclaim_roots:
    - "{home}/ipsw*"
    - "{home}/Applications/Install macOS*.app"
    - "{home}/Downloads/*.ipsw"
    - "{home}/Library/Application Support/Claude/vm_bundles/*"
    - "{home}/Library/Application Support/Claude/claude-code-sessions/*"
    - "{home}/Library/Application Support/Claude/local-agent-mode-sessions/*"
    - "{home}/.codex/state_*.sqlite"
    - "{home}/.codex/thread_history_*.sqlite*"
    - "{home}/.codex/sessions/*"
    - "{home}/.claude/projects/*"
"""
    config.write_text(config_text)
    (root / "config" / "runtime.yaml").write_text(
        "resources:\n"
        "  min_free_gb_soft: 100\n"
        "  min_free_gb_hard: 80\n"
    )
    (root / "data" / "intel" / "macos_variant_targets.json").write_text(
        '[{"version":"26.5.2","build":"25F84"},{"version":"26.5.1","build":"25F80"}]\n'
    )
    (root / "data" / "intel" / "ios_variant_targets.json").write_text(
        '[{"version":"26.6","build":"23G71","device":"iPhone17,1"}]\n'
    )
    (root / "data" / "intel" / "ipados_variant_targets.json").write_text(
        '[{"version":"26.6","build":"23G71","device":"iPad16,6"}]\n'
    )
    return root, home, config


def load_configured(base, name="host_reaper_under_test"):
    root, home, config = build_tree(base)
    env = patched_env(
        APPLEWORM_ROOT=str(root),
        APPLEWORM_OWNER_HOME=str(home),
        APPLEWORM_LAB_RESOURCES_CONFIG=str(config),
        APPLEWORM_HEAVY_CACHE_ROOTS=None,
        APPLEWORM_PROTECTED_TART_BASES=None,
        APPLEWORM_HEAVY_CACHE_FLOOR_GB=None,
        APPLEWORM_HEAVY_CACHE_TARGET_GB=None,
        APPLEWORM_HEAVY_CACHE_MIN_GB=None,
    )
    env.__enter__()
    try:
        return import_host_reaper(name), root, home, config, env
    except Exception:
        env.__exit__(None, None, None)
        raise


class HostReaperTests(unittest.TestCase):
    def test_resource_soft_floor_covers_variant_stage_defaults(self):
        mod = import_host_reaper("host_reaper_stage_floor_contract")
        if not os.path.isfile(mod.RUNTIME_CFG):
            self.skipTest("host-local runtime config absent in this checkout: %s" % mod.RUNTIME_CFG)
        configured = float(mod._yaml_value(mod.RUNTIME_CFG, "resources", "min_free_gb_soft"))
        stage_source = (ROOT / "scripts" / "variant-stage.sh").read_text()
        stage_floors = [int(value) for value in re.findall(r"STAGE_MIN_FREE_GB:-([0-9]+)", stage_source)]

        self.assertTrue(stage_floors)
        self.assertGreaterEqual(configured, max(stage_floors))

    def test_reaper_and_demand_builder_floors_come_from_one_runtime_config(self):
        # The reaper read config/m2.yaml after the open-source prep renamed it to config/runtime.yaml, so it
        # silently fell back to 25/20GB while the Tart victim demand builder refused IPSW-download builds
        # below runtime.yaml's 140GB: the builder waited on a floor the reaper never worked toward.
        with tempfile.TemporaryDirectory() as tmp:
            mod, root, _home, _config, env = load_configured(Path(tmp), "host_reaper_runtime_cfg")
            try:
                self.assertEqual(Path(mod.RUNTIME_CFG), root / "config" / "runtime.yaml")
                mod.configure_host_reaper()
                self.assertEqual(mod.HEAVY_CACHE_FLOOR_GB, 100)
                self.assertEqual(mod.VARIANT_RECLAIM_FLOOR_GB, 100)
                spec = importlib.util.spec_from_file_location(
                    "tart_victim_demand_builder_floors", SCRIPT.with_name("tart-victim-demand-builder.py"))
                builder = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(builder)
                self.assertEqual(builder.disk_floors(), (100, 80))
            finally:
                env.__exit__(None, None, None)
        builder_src = SCRIPT.with_name("tart-victim-demand-builder.py").read_text()
        self.assertNotIn('"config", "runtime.yaml"', builder_src,
                         "the builder must take the runtime config path from host_reaper.RUNTIME_CFG, not a copy")

    def test_heavy_cache_reclaim_tracks_resource_soft_floor(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_resource_floor")
            try:
                mod.configure_host_reaper()

                self.assertEqual(mod.HEAVY_CACHE_FLOOR_GB, 100)
                self.assertGreaterEqual(mod.HEAVY_CACHE_TARGET_GB, 100)
                self.assertEqual(mod.VARIANT_RECLAIM_FLOOR_GB, 100)
                self.assertEqual(mod.DISK_FLOOR_GB, 8)
            finally:
                env.__exit__(None, None, None)

    def test_lab_resources_config_has_no_default(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "appleworm"
            home = Path(td) / "home"
            root.mkdir()
            home.mkdir()
            with patched_env(
                APPLEWORM_ROOT=str(root),
                APPLEWORM_OWNER_HOME=str(home),
                APPLEWORM_LAB_RESOURCES_CONFIG=None,
            ):
                mod = import_host_reaper("host_reaper_no_default")
                with self.assertRaisesRegex(RuntimeError, "no default lab inventory"):
                    mod.lab_resources_config()

    def test_configured_reclaim_roots_and_protected_tart_bases(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_config")
            try:
                mod.configure_host_reaper()

                self.assertIn(str(home / "Downloads" / "*.ipsw"), mod.HEAVY_CACHE_ROOTS)
                self.assertIn(str(home / "ipsw*"), mod.HEAVY_CACHE_ROOTS)
                self.assertIn('"/Applications/Install macOS*.app"', (ROOT / "config" / "lab-resources.yaml").read_text())
                self.assertIn(str(home / "Applications" / "Install macOS*.app"), mod.HEAVY_CACHE_ROOTS)
                self.assertIn(SIP_OFF, mod.PROTECTED_TART_BASES)
                self.assertIn(SIP_ON, mod.PROTECTED_TART_BASES)
                self.assertIn(str(home / ".codex" / "thread_history_*.sqlite*"), mod.HEAVY_CACHE_ROOTS)
                self.assertIn(str(home / ".codex" / "sessions" / "*"), mod.HEAVY_CACHE_ROOTS)
                self.assertIn(str(home / ".claude" / "projects" / "*"), mod.HEAVY_CACHE_ROOTS)
                self.assertIn(
                    str(home / "Library" / "Application Support" / "Claude" / "claude-code-sessions" / "*"),
                    mod.HEAVY_CACHE_ROOTS,
                )
                self.assertIn(
                    str(home / "Library" / "Application Support" / "Claude" / "local-agent-mode-sessions" / "*"),
                    mod.HEAVY_CACHE_ROOTS,
                )
                self.assertTrue(mod.safe_heavy_cache_root(str(home / "ipsw-macos")))
                self.assertTrue(mod.safe_heavy_cache_root("/Applications/Install macOS Sequoia.app"))
                self.assertTrue(
                    mod.safe_heavy_cache_root(
                        "/Applications/Install macOS Sequoia.app/Contents/SharedSupport/SharedSupport.dmg"
                    )
                )
                self.assertTrue(mod.safe_heavy_cache_root(str(home / "Applications" / "Install macOS Tahoe.app")))
                self.assertFalse(mod.safe_heavy_cache_root("/Applications/Xcode.app"))
                self.assertFalse(mod.safe_heavy_cache_root(str(home / ".tart" / "vms" / SIP_OFF)))
            finally:
                env.__exit__(None, None, None)

    def test_reap_ipsw_temp_removes_stale_unheld_extract_dirs_only(self):
        # `ipsw extract --remote` killed mid-run leaves multi-GB ipsw_extract_* dirs in the owner's
        # TMPDIR that nothing ever reads again (26GB live on 2026-12-13); reap them when stale and
        # not held open, independent of disk pressure.
        with tempfile.TemporaryDirectory() as td:
            mod = import_host_reaper("host_reaper_ipsw_temp")
            tmp_root = Path(td) / "var" / "folders" / "xx" / "yy" / "T"
            tmp_root.mkdir(parents=True)
            now = time.time()
            stale = tmp_root / "ipsw_extract_remote_dyld111"
            held = tmp_root / "ipsw_extract_remote_dmg222"
            young = tmp_root / "ipsw_extract_remote_dyld333"
            other = tmp_root / "unrelated_tool_tmp"
            for d in (stale, held, young, other):
                d.mkdir()
                (d / "blob").write_bytes(b"x" * 4096)
            old = now - 7 * 3600
            for d in (stale, held, other):
                os.utime(d / "blob", (old, old))
                os.utime(d, (old, old))
            mod.OWNER_UID = os.getuid()
            mod.IPSW_TEMP_ROOT_GLOBS = (str(Path(td) / "var" / "folders" / "*" / "*" / "T"),)
            with mock.patch.object(mod, "path_held_open", side_effect=lambda p: Path(p) == held):
                removed, _ = mod.reap_ipsw_temp(now)
            self.assertEqual(removed, 1)
            self.assertFalse(stale.exists(), "stale unheld ipsw extract dir must be reaped")
            self.assertTrue(held.exists(), "a dir some process holds open must survive")
            self.assertTrue(young.exists(), "a dir younger than the age gate must survive")
            self.assertTrue(other.exists(), "non-ipsw temp dirs are out of scope")

    def test_default_heavy_cache_threshold_is_half_gib(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_half_gib_floor")
            try:
                mod.configure_host_reaper()
                downloads = home / "Downloads"
                downloads.mkdir()
                small = downloads / "small.ipsw"
                big = downloads / "big.ipsw"
                with small.open("wb") as f:
                    f.truncate(int(0.49 * 1024 ** 3))
                with big.open("wb") as f:
                    f.truncate(int(0.51 * 1024 ** 3))

                self.assertEqual(mod.HEAVY_CACHE_MIN_GB, 0.5)
                mod.HEAVY_CACHE_ROOTS = (str(downloads / "*.ipsw"),)

                paths = {Path(row[2]) for row in mod.heavy_cache_candidates(2_000_000_000, include_young=True)}

                self.assertNotIn(small, paths)
                self.assertIn(big, paths)
            finally:
                env.__exit__(None, None, None)

    def test_heavy_cache_candidates_split_container_around_protected_descendants(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_protected_descendant")
            try:
                mod.configure_host_reaper()
                cache_root = home / "ipsw-macos"
                protected = cache_root / "26.5.1" / "UniversalMac_26.5.1_25F80_Restore.ipsw"
                stale = cache_root / "25.0"
                protected.parent.mkdir(parents=True)
                stale.mkdir(parents=True)
                protected.write_bytes(b"protected")
                (stale / "old.ipsw").write_bytes(b"stale")
                mod.HEAVY_CACHE_ROOTS = (str(cache_root),)
                mod.HEAVY_CACHE_MIN_GB = 0

                paths = {Path(row[2]) for row in mod.heavy_cache_candidates(2_000_000_000, include_young=True)}

                self.assertNotIn(cache_root, paths)
                self.assertNotIn(protected, paths)
                self.assertIn(stale, paths)
            finally:
                env.__exit__(None, None, None)

    def test_full_installer_wildcard_reclaims_whole_app_bundle(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_full_installer_app")
            try:
                mod.configure_host_reaper()
                app = home / "Applications" / "Install macOS Sequoia.app"
                dmg = app / "Contents" / "SharedSupport" / "SharedSupport.dmg"
                dmg.parent.mkdir(parents=True)
                dmg.write_bytes(b"installer")

                mod.HEAVY_CACHE_ROOTS = (str(home / "Applications" / "Install macOS*.app"),)
                paths = {Path(row[2]) for row in mod.heavy_cache_candidates(2_000_000_000, include_young=True)}

                self.assertIn(app, paths)
                self.assertNotIn(app / "Contents", paths)

                mod.full_installer_app_in_use = lambda path: False
                self.assertTrue(mod.remove_path(str(app)))
                self.assertFalse(app.exists())
            finally:
                env.__exit__(None, None, None)

    def test_wildcard_cache_container_reclaims_children_not_whole_root(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_wildcard_container")
            try:
                mod.configure_host_reaper()
                cache_root = home / "ipsw-macos"
                first = cache_root / "25.0"
                second = cache_root / "25.1"
                first.mkdir(parents=True)
                second.mkdir()
                (first / "old.ipsw").write_bytes(b"first")
                (second / "old.ipsw").write_bytes(b"second")
                mod.HEAVY_CACHE_ROOTS = (str(home / "ipsw*"),)
                mod.HEAVY_CACHE_MIN_GB = 0

                paths = {Path(row[2]) for row in mod.heavy_cache_candidates(2_000_000_000, include_young=True)}

                self.assertNotIn(cache_root, paths)
                self.assertEqual(paths, {first, second})
            finally:
                env.__exit__(None, None, None)

    def test_reap_claude_debug_bounds_stale_files(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_claude_debug")
            try:
                debug = home / ".claude" / "debug"
                debug.mkdir(parents=True)
                newest = debug / "newest.txt"
                second = debug / "second.txt"
                excess = debug / "excess.txt"
                stale = debug / "stale.txt"
                for path in [newest, second, excess, stale]:
                    path.write_bytes(b"x")
                os.utime(newest, (20_000, 20_000))
                os.utime(second, (19_000, 19_000))
                os.utime(excess, (18_000, 18_000))
                os.utime(stale, (1_000, 1_000))

                mod.CLAUDE_DEBUG_DIRS = (str(debug),)
                mod.CLAUDE_DEBUG_AGE_D = 1
                mod.CLAUDE_DEBUG_KEEP = 2
                mod.CLAUDE_DEBUG_CAP_MB = 128
                removed = mod.reap_claude_debug(100_000)

                self.assertEqual(removed, 2)
                self.assertTrue(newest.exists())
                self.assertTrue(second.exists())
                self.assertFalse(excess.exists())
                self.assertFalse(stale.exists())
            finally:
                env.__exit__(None, None, None)

    def test_cap_huntlog_writes_tail_under_ignored_logs_dir(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_huntlog_tail")
            try:
                mod.HUNTLOG_CAP_MB = 1
                mod.HUNTLOG_TAIL = str(root / "logs" / "hunt.log.tail")
                legacy_tail = root / "hunt.log.tail"
                legacy_tail.write_bytes(b"stale")
                huntlog = root / "hunt.log"
                huntlog.write_bytes(b"a" * (3 * 1024 * 1024))

                mod.cap_huntlog()

                self.assertEqual(huntlog.stat().st_size, 0)
                self.assertFalse(legacy_tail.exists())
                tail = root / "logs" / "hunt.log.tail"
                self.assertTrue(tail.exists())
                self.assertEqual(tail.stat().st_size, 2 * 1024 * 1024)
            finally:
                env.__exit__(None, None, None)

    def test_variant_assets_protected_until_completion_marker(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, home, _, env = load_configured(td, "host_reaper_variant_protect")
            try:
                mod.configure_host_reaper()
                vk = root / "work" / "variant-kernel"
                vki = root / "work" / "variant-kernel-ios"
                vkip = root / "work" / "variant-kernel-ipados"
                vd = root / "work" / "variant-diff"
                vdi = root / "work" / "variant-diff-ios"
                vdip = root / "work" / "variant-diff-ipados"
                for path in (vk, vki, vkip, vd, vdi, vdip):
                    path.mkdir()
                old = 1_700_000_000
                for path in (vk, vki, vkip, vd, vdi, vdip):
                    os.utime(path, (old, old))
                ipsw = home / "Downloads" / "UniversalMac_26.5.1_25F80_Restore.ipsw"
                mobile_ipsw = home / "Downloads" / "iPhone17,1_26.6_23G71_Restore.ipsw"
                ipsw.parent.mkdir()
                ipsw.write_bytes(b"x")
                mobile_ipsw.write_bytes(b"x")

                work_paths = {Path(p).name for p, _ in mod.work_dirs_by_mtime()}
                for name in ("variant-kernel", "variant-kernel-ios", "variant-kernel-ipados",
                             "variant-diff", "variant-diff-ios", "variant-diff-ipados"):
                    self.assertNotIn(name, work_paths)
                self.assertTrue(mod.variant_asset_protected(str(ipsw)))
                self.assertTrue(mod.variant_asset_protected(str(mobile_ipsw)))
                self.assertFalse(mod.safe_heavy_cache_root(str(ipsw)))
            finally:
                env.__exit__(None, None, None)

    def test_variant_target_ipsw_suffixes_include_demand_rows_past_first_five(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_all_targets")
            try:
                rows = [
                    {"version": f"26.{i}", "build": f"25A{i}"} for i in range(1, 7)
                ]
                (root / "data" / "intel" / "macos_variant_targets.json").write_text(
                    __import__("json").dumps(rows) + "\n"
                )

                suffixes = mod.variant_target_ipsw_suffixes()

                self.assertIn("_26.6_25A6_Restore.ipsw", suffixes)
            finally:
                env.__exit__(None, None, None)

    def test_variant_assets_protected_after_completion_marker(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_complete")
            try:
                mod.configure_host_reaper()
                vk = root / "work" / "variant-kernel"
                vk.mkdir()
                targets = root / "data" / "intel" / "macos_variant_targets.json"
                marker = root / "work" / ".variant-hunted-complete"
                marker.write_text("complete\n")
                os.utime(targets, (100, 100))
                os.utime(marker, (200, 200))

                # Managed variant asset dirs must stay protected even after the
                # completion marker is written; pipeline metrics and the variant
                # queue still depend on the staged inputs/diffs.
                self.assertTrue(mod.variant_asset_protected(str(vk)))
                work_paths = {Path(p).name for p, _ in mod.work_dirs_by_mtime()}
                self.assertNotIn("variant-kernel", work_paths)
                # Evidence roots referenced by ledger rows are never whole-dir GC candidates; a plain stale dir still is.
                for name in ("leads", "verify-vm-evidence", "stale-scratch"):
                    (root / "work" / name).mkdir()
                work_paths = {Path(p).name for p, _ in mod.work_dirs_by_mtime()}
                self.assertNotIn("leads", work_paths)
                self.assertNotIn("verify-vm-evidence", work_paths)
                self.assertIn("stale-scratch", work_paths)
            finally:
                env.__exit__(None, None, None)

    def _variant_reclaim_tree(self, mod, root, age_days=30.0, complete=True):
        vd = root / "work" / "variant-diff-ios"
        vd.mkdir()
        targets = root / "data" / "intel" / "macos_variant_targets.json"
        marker = root / "work" / ".variant-hunted-complete"
        marker.write_text("complete\n")
        if complete:
            os.utime(targets, (100, 100)); os.utime(marker, (200, 200))
        else:
            os.utime(targets, (300, 300)); os.utime(marker, (200, 200))
        now = 1_000_000_000.0
        os.utime(vd, (now - age_days * 86400, now - age_days * 86400))
        return vd, now

    def test_variant_asset_reclaimable_when_complete_stale_and_under_pressure(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_reclaim")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 20
                mod.VARIANT_ASSET_GRACE_D = 14
                vd, now = self._variant_reclaim_tree(mod, root)
                self.assertTrue(mod.variant_asset_reclaimable(str(vd), 11.0, now))
                mod.disk_free_gb = lambda: 11.0
                mod._PRESSURE_CACHE = {"t": 0.0, "free": None}
                self.assertFalse(mod.variant_asset_protected(str(vd)))
                names = {Path(p).name for p, _ in mod.work_dirs_by_mtime()}
                self.assertIn("variant-diff-ios", names)
            finally:
                env.__exit__(None, None, None)

    def test_in_flight_target_ipsw_download_is_never_reaped(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_inflight_partial")
            try:
                mod.configure_host_reaper()
                ipsw_root = home / "ipsw-macos"
                target_dir = ipsw_root / "26.5.1"
                other_dir = ipsw_root / "26.4"
                target_dir.mkdir(parents=True)
                other_dir.mkdir(parents=True)
                partial = target_dir / "UniversalMac_26.5.1_25F80_Restore.ipsw.partial"
                stale = other_dir / "UniversalMac_26.4_99Z99_Restore.ipsw.partial"
                for path in (partial, stale):
                    with path.open("wb") as f:
                        f.truncate(int(0.6 * 1024 ** 3))
                mod.HEAVY_CACHE_ROOTS = (str(ipsw_root / "*"),)

                self.assertTrue(mod.variant_asset_protected(str(partial)))
                self.assertFalse(mod.safe_heavy_cache_root(str(partial)))
                paths = {Path(row[2]) for row in mod.heavy_cache_candidates(2_000_000_000, include_young=True)}
                self.assertNotIn(target_dir, paths, "version dir holding an in-flight target download must not be reaped whole")
                self.assertNotIn(partial, paths)
                # Opposite edge: a partial for a build that is NOT a current target stays reclaimable.
                self.assertFalse(mod.variant_asset_protected(str(stale)))
                self.assertIn(other_dir, paths)
            finally:
                env.__exit__(None, None, None)

    def test_variant_asset_protected_when_disk_not_under_pressure(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_nopressure")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 20
                mod.VARIANT_ASSET_GRACE_D = 14
                vd, now = self._variant_reclaim_tree(mod, root)
                self.assertFalse(mod.variant_asset_reclaimable(str(vd), 50.0, now))
            finally:
                env.__exit__(None, None, None)

    def test_variant_asset_protected_within_grace_window(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_grace")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 20
                mod.VARIANT_ASSET_GRACE_D = 14
                vd, now = self._variant_reclaim_tree(mod, root, age_days=2.0)
                self.assertFalse(mod.variant_asset_reclaimable(str(vd), 11.0, now))
            finally:
                env.__exit__(None, None, None)

    def test_variant_asset_protected_when_campaign_incomplete(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_incomplete")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 20
                mod.VARIANT_ASSET_GRACE_D = 14
                vd, now = self._variant_reclaim_tree(mod, root, complete=False)
                self.assertFalse(mod.variant_asset_reclaimable(str(vd), 11.0, now))
            finally:
                env.__exit__(None, None, None)

    def test_variant_current_target_asset_never_reclaimable(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, _, _, env = load_configured(td, "host_reaper_variant_current")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 20
                mod.VARIANT_ASSET_GRACE_D = 14
                suffixes = list(mod.variant_target_ipsw_suffixes())
                self.assertTrue(suffixes)
                cur = root / "work" / ("current" + suffixes[0])
                cur.mkdir()
                now = 1_000_000_000.0
                os.utime(cur, (now - 30 * 86400, now - 30 * 86400))
                marker = root / "work" / ".variant-hunted-complete"
                marker.write_text("complete\n")
                os.utime(root / "data" / "intel" / "macos_variant_targets.json", (100, 100))
                os.utime(marker, (200, 200))
                self.assertFalse(mod.variant_asset_reclaimable(str(cur), 11.0, now))
                mod.disk_free_gb = lambda: 11.0
                mod._PRESSURE_CACHE = {"t": 0.0, "free": None}
                self.assertTrue(mod.variant_asset_protected(str(cur)))
            finally:
                env.__exit__(None, None, None)

    def test_unresolved_floor_routes_feedback_with_resolver_context(self):
        with tempfile.TemporaryDirectory() as td:
            mod, root, home, _, env = load_configured(td, "host_reaper_feedback")
            try:
                mod.configure_host_reaper()
                mod.HEAVY_CACHE_MIN_GB = 0

                downloads = home / "Downloads"
                downloads.mkdir()
                candidate = downloads / "unused.ipsw"
                candidate.write_bytes(b"x")

                args_file = Path(td) / "appleworm-mem.args"
                mem = root / "bin" / "appleworm-mem"
                mem.write_text(
                    "#!/bin/sh\n"
                    "for arg in \"$@\"; do printf '%s\\n' \"$arg\"; done > \"$APPLEWORM_TEST_ARGS\"\n"
                    "echo recorded feedback issue\n"
                )
                mem.chmod(0o755)

                with patched_env(APPLEWORM_TEST_ARGS=str(args_file)):
                    self.assertTrue(mod.record_disk_floor_feedback(0, 0, 0, candidate.stat().st_mtime))
                args = args_file.read_text()

                self.assertIn("host-reaper", args)
                self.assertIn("disk floor unresolved after local reclaim", args)
                self.assertIn("df -g /System/Volumes/Data", args)
                self.assertIn("unused.ipsw", args)
                self.assertIn(SIP_ON, args)
                self.assertIn("Never remove protected Tart bases", args)
            finally:
                env.__exit__(None, None, None)

    def test_reclaim_candidate_summary_explains_empty_roots(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_empty_roots")
            try:
                mod.configure_host_reaper()
                summary = mod.reclaim_candidate_summary(1_700_000_000)
                self.assertIn("no configured-root candidates", summary)
                self.assertIn("patterns=", summary)
                self.assertIn("unmatched=", summary)
                self.assertIn("matched_roots=0", summary)
            finally:
                env.__exit__(None, None, None)

    def test_reclaim_candidate_summary_explains_filtered_roots(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_filtered_roots")
            try:
                mod.configure_host_reaper()
                downloads = home / "Downloads"
                downloads.mkdir()
                candidate = downloads / "tiny.ipsw"
                candidate.write_bytes(b"x")
                mod.HEAVY_CACHE_MIN_GB = 1

                summary = mod.reclaim_candidate_summary(candidate.stat().st_mtime)

                self.assertIn("no configured-root candidates", summary)
                self.assertIn("small=1", summary)
                self.assertIn("units=1", summary)
            finally:
                env.__exit__(None, None, None)

    def test_reclaim_candidate_summary_surfaces_variant_pressure_debt(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_variant_pressure_summary")
            try:
                mod.configure_host_reaper()
                mod.LAST_VARIANT_PRESSURE_SUMMARY = (
                    "protected current-demand raw IPSWs: /Users/example/ipsw-macos/26.6.2/UniversalMac_26.6.2_25G83_Restore.ipsw "
                    "platform=macos build=25G83 missing=kernelcache priority=135 rows=99 size=18.4GB"
                )

                summary = mod.reclaim_candidate_summary(1_700_000_000)

                self.assertIn("no stale configured-root candidates", summary)
                self.assertIn("protected current-demand raw IPSWs", summary)
                self.assertIn("missing=kernelcache", summary)
            finally:
                env.__exit__(None, None, None)

    def test_variant_pressure_summary_extracts_protected_lines(self):
        mod = import_host_reaper("host_reaper_variant_pressure_parse")

        summary = mod.variant_pressure_summary(
            "[2026-10-08T00:00:00] PRESSURE-IPSW: no redundant raw IPSWs; protected current-demand raw IPSWs: ipsw build=25G83\n"
            "[2026-10-08T00:00:00] PRESSURE: no absent-from-current-demand variant caches to prune; protected current-demand partial caches: cache priority=135\n"
            "[2026-10-08T00:00:00] TOTAL freed 0 bytes\n"
        )

        self.assertIn("protected current-demand raw IPSWs", summary)
        self.assertIn("protected current-demand partial caches", summary)
        self.assertNotIn("TOTAL freed", summary)

    # --- orphan reaping: derived owner-tree cost rule + signature class ------------------------
    def _orphan_mod(self, tmp):
        root = os.path.join(tmp, "appleworm")
        os.makedirs(root, exist_ok=True)
        with patched_env(APPLEWORM_ROOT=root, APPLEWORM_OWNER_UID="501",
                         APPLEWORM_ORPHAN_AGE_S="600", APPLEWORM_ORPHAN_CPU_S="1800"):
            return import_host_reaper("host_reaper_orphans"), root

    def test_cputime_s_parses_ps_time_column(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
        self.assertAlmostEqual(mod.cputime_s("1582:32.87"), 1582 * 60 + 32.87, places=2)
        self.assertAlmostEqual(mod.cputime_s("0:06.44"), 6.44, places=2)
        self.assertAlmostEqual(mod.cputime_s("01-04:44:28"), 86400 + 4 * 3600 + 44 * 60 + 28, places=2)

    def test_parentless_owner_tree_cpu_hog_is_reaped_without_a_signature(self):
        # RED before the cost rule: nine parentless fuzzilli REPRL children (uid 501, ~1580 CPU
        # minutes, 30h old) matched no ORPHAN_HIT signature and survived for a day.
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = os.path.join(tmp, "fuzzilli-m2", "jsc") + " --validateOptions=true --reprl"
            row = (96652, 1, 106641, cmd, 501, 94952.9)
            self.assertEqual(mod.orphan_reason(row), "owner-cost")

    def test_orphaned_log_stream_observer_is_reaped_by_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = 'log stream --predicate subsystem == "com.apple.sharingd" --info --debug'
            self.assertEqual(mod.orphan_reason((21980, 1, 74794, cmd, 501, 9323.0)), "signature")

    def test_orphaned_recursive_grep_cwd_relative_is_reaped_by_signature(self):
        # Runtime evidence 2026-10-27: parentless `grep -r isomorphic .` / `grep -rn
        # 12345678_ .` (cwd=/Users/example/appleworm) survived 51+ min at ~65% CPU
        # each and pushed load to ~35, starving the SIP-on Packer boot command. The
        # absolute-path sibling was caught by "appleworm/work"; the cwd-relative
        # `. ` form matched no ORPHAN_HIT signature.
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = 'grep -r isomorphic .'
            self.assertEqual(mod.orphan_reason((89420, 1, 3066, cmd, 501, 1980.0)), "signature")
            cmd = 'grep -rn 12345678_ .'
            self.assertEqual(mod.orphan_reason((32765, 1, 5025, cmd, 501, 2970.0)), "signature")
            cmd = 'grep -r CVE-2026-86914 .'
            self.assertEqual(mod.orphan_reason((40000, 1, 700, cmd, 501, 0.0)), "signature")

    def test_parented_recursive_grep_is_left_alone(self):
        # Opposite edge: a still-running in-cycle recursive grep (alive parent, old enough
        # to pass the age gate) must not be reaped just because its command carries the
        # recursive flag — only parentless orphans are.
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = 'grep -r foo /some/scope'
            self.assertEqual(mod.orphan_reason((50000, 42, 900, cmd, 501, 40.0)), "")

    def test_orphaned_relative_work_helper_is_reaped_by_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = "/bin/zsh work/leads/yield_old/runs/cycle/tmp/gk_guest_probe2.zsh"
            self.assertEqual(mod.orphan_reason((21635, 1, 84303, cmd, 501, 0.0)), "signature")

    def test_orphaned_relative_work_assignment_is_reaped_by_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = (
                "/bin/zsh -c "
                "p=work/leads/keychain-ucsp-changeacl-caller-26a428/runs/cycle-15/tmp; "
                'k="$p/probe.keychain-db"; security find-generic-password -w "$k"'
            )
            self.assertEqual(mod.orphan_reason((42687, 1, 298377, cmd, 501, 0.0)), "signature")

    def test_orphaned_appleworm_tmp_helper_is_reaped_by_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            cmd = (
                "/opt/homebrew/Cellar/python@3.14/bin/Python ippsrv.py "
                "19632 /tmp/appleworm-pui9/ipp.log"
            )
            self.assertEqual(mod.orphan_reason((53572, 1, 83932, cmd, 501, 0.0)), "signature")

    def test_parentless_tart_base_refresh_is_protected_control_plane(self):
        # The launchd one-shot is intentionally parentless and can exceed ORPHAN_AGE_S
        # while pulling/verifying a base. Reaping it strands stale Tart candidates and
        # blocks exact-host base production.
        with tempfile.TemporaryDirectory() as tmp:
            mod, root = self._orphan_mod(tmp)
            cmd = os.path.join(root, "bin", "appleworm-mem") + " tart-base-refresh --force"
            self.assertEqual(mod.orphan_reason((71349, 1, 676, cmd, 501, 0.0)), "")

    def test_parentless_yield_plan_execute_is_protected_control_plane(self):
        # Runtime evidence 2026-10-04/06: host-reaper killed parentless
        # apple-cve-variant-diff executors after the wrapper reparented, preventing
        # deterministic patch-diff work from producing artifacts.
        with tempfile.TemporaryDirectory() as tmp:
            mod, root = self._orphan_mod(tmp)
            cmd = (
                os.path.join(root, "bin", "appleworm-mem")
                + " yield-plan execute -kind apple-cve-variant-diff -lead apple-cve-cve-2026-869"
            )
            self.assertEqual(mod.orphan_reason((52835, 1, 686, cmd, 501, 20.0)), "")

    def test_orphan_rule_spares_system_homebrew_young_parented_and_protected(self):
        # Opposite-edge: every neighbouring valid process must still be left alone.
        with tempfile.TemporaryDirectory() as tmp:
            mod, root = self._orphan_mod(tmp)
            owner_exe = os.path.join(tmp, "fuzzilli-m2", "jsc") + " --reprl"
            cases = {
                "system-app-parentless-cpu-hog": (
                    1205, 1, 122308,
                    "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder", 501, 99999.0),
                "homebrew-proxy-parentless-cpu-hog": (
                    5676, 1, 34488,
                    "/opt/homebrew/Cellar/python@3.11/bin/Python -E /Users/x/.local/bin/headroom proxy",
                    501, 99999.0),
                "owner-tree-below-cpu-gate": (4242, 1, 100000, owner_exe, 501, 1799.0),
                "owner-tree-young": (4243, 1, 599, owner_exe, 501, 99999.0),
                "owner-tree-with-live-parent": (4244, 90722, 100000, owner_exe, 501, 99999.0),
                "owner-tree-other-uid": (4245, 1, 100000, owner_exe, 0, 99999.0),
                "owner-tree-protected-name": (
                    4246, 1, 100000,
                    os.path.join(root, "runner", "run-autonomous.mjs") + " watchdog", 501, 99999.0),
                "relative-argv0": (4247, 1, 100000, "jsc --reprl", 501, 99999.0),
            }
            for name, row in cases.items():
                self.assertEqual(mod.orphan_reason(row), "", "must not reap %s" % name)

    def test_reap_orphans_kills_subtree_and_tolerates_legacy_four_tuples(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            killed_pids = []
            mod.os.kill = lambda pid, sig: killed_pids.append(pid)
            cmd = os.path.join(tmp, "fuzzilli-m2", "jsc") + " --reprl"
            rows = [
                (700, 1, 100000, cmd, 501, 99999.0),
                (701, 700, 100000, "child-of-orphan", 501, 0.0),
                (702, 1, 100000, "/System/Library/CoreServices/Finder", 501, 99999.0),
                (703, 1, 100000, "legacy-four-tuple-row"),   # 4-tuple: no uid/cpu -> never owner-cost
            ]
            self.assertEqual(mod.reap_orphans(rows), 2)
            self.assertEqual(sorted(killed_pids), [700, 701])

    def test_reexec_fires_only_after_the_reaper_source_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            mod, _ = self._orphan_mod(tmp)
            calls = []
            mod.os.execv = lambda exe, argv: calls.append((exe, argv))
            start = mod.source_mtime()
            self.assertTrue(start > 0)
            # opposite edge: unchanged source must never re-exec the daemon
            mod.reexec_if_source_changed(start)
            self.assertEqual(calls, [])
            # and a changed source must
            mod.reexec_if_source_changed(start - 60)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1][1], mod.SOURCE_PATH)

    def test_reap_disk_handles_dropped_zero_still_below_floor(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_floor")
            try:
                mod.configure_host_reaper()
                mod.DISK_FLOOR_GB = 8
                mod.HEAVY_CACHE_FLOOR_GB = 25
                mod.disk_free_gb = lambda: 0

                routed = []
                slacks = []
                mod.record_disk_floor_feedback = lambda before, after, dropped, now, floor_gb=None, floor_label="hard": routed.append((before, after, dropped)) or True
                mod.slack = lambda text: slacks.append(text)

                mod.reap_disk()

                self.assertEqual([(0, 0, 0)], routed)
                self.assertTrue(slacks)
                self.assertIn("dropped 0 oldest work dirs", slacks[0])
                self.assertIn("feedback issue routed", slacks[0])
            finally:
                env.__exit__(None, None, None)

    def test_reap_disk_routes_unresolved_heavy_cache_floor_before_hard_floor(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_heavy_floor")
            try:
                mod.configure_host_reaper()
                mod.DISK_FLOOR_GB = 8
                mod.HEAVY_CACHE_FLOOR_GB = 50
                mod.HEAVY_CACHE_TARGET_GB = 60
                mod.disk_free_gb = lambda: 42
                mod.reap_heavy_caches = lambda now, target: (0, 0)

                routed = []
                slacks = []
                mod.record_disk_floor_feedback = lambda before, after, dropped, now, floor_gb=None, floor_label="hard": routed.append((before, after, dropped, floor_gb, floor_label)) or True
                mod.slack_throttled = lambda key, text: slacks.append((key, text))

                mod.reap_disk()

                self.assertEqual([(42, 42, 0, 50, "heavy-cache")], routed)
                self.assertTrue(slacks)
                self.assertEqual(slacks[0][0], "heavy-cache-floor-unresolved")
            finally:
                env.__exit__(None, None, None)

    def test_reap_disk_defers_heavy_cache_floor_when_only_current_demand_remains(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_heavy_floor_current_demand")
            try:
                mod.configure_host_reaper()
                mod.DISK_FLOOR_GB = 8
                mod.VARIANT_RECLAIM_FLOOR_GB = 50
                mod.HEAVY_CACHE_FLOOR_GB = 50
                mod.HEAVY_CACHE_TARGET_GB = 60
                mod.disk_free_gb = lambda: 42
                mod.reap_variant_pressure_caches = lambda floor: setattr(
                    mod,
                    "LAST_VARIANT_PRESSURE_SUMMARY",
                    "PRESSURE-IPSW: no redundant raw IPSWs; protected current-demand raw IPSWs: /Users/example/ipsw-macos/26.6/Restore.ipsw",
                ) or 0
                mod.reap_heavy_caches = lambda now, target: (0, 0)

                routed = []
                slacks = []
                logs = []
                mod.record_disk_floor_feedback = lambda before, after, dropped, now, floor_gb=None, floor_label="hard": routed.append((before, after, dropped, floor_gb, floor_label)) or True
                mod.slack_throttled = lambda key, text: slacks.append((key, text))
                mod.log = lambda text: logs.append(text)

                mod.reap_disk()

                self.assertEqual(routed, [])
                self.assertEqual(slacks, [])
                self.assertTrue(any("heavy-cache floor deferred" in text for text in logs))
            finally:
                env.__exit__(None, None, None)

    def test_reap_heavy_caches_reclaims_young_cache_under_pressure(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, home, _, env = load_configured(td, "host_reaper_young_cache_pressure")
            try:
                mod.configure_host_reaper()
                cache = home / "ipsw-ios" / "26.5.2" / "dyld_out"
                cache.mkdir(parents=True)
                (cache / "blob").write_bytes(b"x")
                now = 2_000_000_000
                os.utime(cache, (now - 3600, now - 3600))

                mod.HEAVY_CACHE_ROOTS = (str(cache),)
                mod.HEAVY_CACHE_MIN_GB = 0
                mod.HEAVY_CACHE_AGE_D = 7
                mod.HEAVY_CACHE_FLOOR_GB = 50
                removed = []
                mod.remove_path = lambda path: removed.append(Path(path)) or True

                mod.disk_free_gb = lambda: 60
                dropped, _ = mod.reap_heavy_caches(now, 140)
                self.assertEqual(dropped, 0)
                self.assertEqual(removed, [])

                mod.disk_free_gb = lambda: 39
                dropped, _ = mod.reap_heavy_caches(now, 140)
                self.assertEqual(dropped, 1)
                self.assertEqual(removed, [cache])
            finally:
                env.__exit__(None, None, None)

    def test_variant_pressure_prune_runs_before_heavy_cache_escalation(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_variant_pressure_prune")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 50
                mod.HEAVY_CACHE_FLOOR_GB = 50
                mod.HEAVY_CACHE_TARGET_GB = 50
                free = {"gb": 35}
                calls = []
                heavy_calls = []

                mod.disk_free_gb = lambda: free["gb"]
                def prune(floor):
                    calls.append(floor)
                    free["gb"] = 55
                    return 20
                mod.reap_variant_pressure_caches = prune
                mod.reap_heavy_caches = lambda now, target: heavy_calls.append((now, target)) or (0, 0)

                mod.reap_disk()

                self.assertEqual(calls, [50])
                self.assertEqual(heavy_calls, [])
            finally:
                env.__exit__(None, None, None)

    def test_variant_pressure_prune_skips_when_above_floor(self):
        with tempfile.TemporaryDirectory() as td:
            mod, _, _, _, env = load_configured(td, "host_reaper_variant_pressure_skip")
            try:
                mod.configure_host_reaper()
                mod.VARIANT_RECLAIM_FLOOR_GB = 50
                mod.HEAVY_CACHE_FLOOR_GB = 50
                mod.disk_free_gb = lambda: 60
                calls = []
                mod.reap_variant_pressure_caches = lambda floor: calls.append(floor) or 0

                mod.reap_disk()

                self.assertEqual(calls, [])
            finally:
                env.__exit__(None, None, None)



# ---------------------------------------------------------------------------------------------
# Host disk census (scripts/host_reaper.py run_host_census). Temp root/home with a stubbed subprocess seam, clock,
# disk and process table: no test touches the real home, the real Tart store, or any real tool.
# ---------------------------------------------------------------------------------------------
MIB, GIB = 1024 ** 2, 1024 ** 3
NOW = float(int(time.time()))
VICTIM = "macos-27.2-26b5101f-sipon"


def write_bytes(path, n, mtime=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"x" * n)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def iso(unix):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(unix))


class CensusHarness:
    """`on(pred, resp)` registers a subprocess answer (later registrations win); unstubbed commands answer rc=127
    and lsof answers 'nothing open'."""

    def __init__(self, td, free_gb=30.0, env=None):
        self.td = Path(td)
        self.mod, self.root, self.home, self.config, self._env = load_configured(td, "host_reaper_census")
        self.apps = self.home / "Applications"
        self.apps.mkdir()
        self.vms = self.home / ".tart" / "vms"
        self.vms.mkdir(parents=True)
        updates = {"APPLEWORM_FULL_INSTALLER_APP_DIRS": str(self.apps), "APPLEWORM_HOST_RECLAIM": None,
                   "APPLEWORM_TART_VMS_DIR": None, "APPLEWORM_MEM_BIN": None}
        updates.update(env or {})
        self._extra = patched_env(**updates)
        self._extra.__enter__()
        m = self.mod
        m.configure_host_reaper()
        self.free_gb, self.ps_rows, self.calls, self.rules = free_gb, [], [], []
        self.real_run = m.run_cmd
        m.disk_free_gb = lambda: self.free_gb
        m.ps_all = lambda: list(self.ps_rows)
        m.run_cmd = lambda argv, timeout=60, owner=False: self._run(argv)
        m.log = lambda msg: None
        m.CACHE_MIN_CLEAN_BYTES = 1
        self.on(lambda a: a[0] == "/usr/sbin/lsof", (1, "", ""))

    def on(self, pred, resp):
        self.rules.insert(0, (pred, resp))

    def _run(self, argv):
        argv = [str(x) for x in argv]
        self.calls.append(argv)
        for pred, resp in self.rules:
            if pred(argv):
                return resp(argv) if callable(resp) else resp
        return 127, "", "unstubbed"

    def called(self, *prefix):
        return any(c[:len(prefix)] == list(prefix) for c in self.calls)

    def close(self):
        self._extra.__exit__(None, None, None)
        self._env.__exit__(None, None, None)

    def installer(self, name, mtime, size=2 * MIB):
        d = self.apps / name
        write_bytes(d / "Contents" / "payload", size)
        os.utime(d, (mtime, mtime))
        return d

    def tart_vm(self, name, size=4096, disk=False, mtime=None):
        d = self.vms / name
        write_bytes(d / "config.json", size)
        if disk:
            write_bytes(d / "disk.img", 4096)
        os.utime(d, (NOW - 86400 if mtime is None else mtime,) * 2)
        return d

    def tart_list(self, vms):
        self.on(lambda a: a[:3] == ["tart", "list", "--format"], (0, json.dumps(vms), ""))

    def lab(self, bases):
        doc = {"tart": {"sip_on_base": SIP_ON, "sip_off_base": SIP_OFF, "sip_off_fallback_base": "", "bases": bases}}
        self.on(lambda a: "lab-resources" in a and "-json" in a and "-base-demand" not in a, (0, json.dumps(doc), ""))

    def demand(self, rows):
        self.on(lambda a: "-base-demand" in a, (1, "", "oracle down") if rows == "fail" else (0, json.dumps(rows), ""))

    def package(self, name, **rec):
        p = self.root / "submissions" / name / "PACKAGE_STATUS.json"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(rec))


@contextlib.contextmanager
def census_harness(**kw):
    with tempfile.TemporaryDirectory() as td:
        h = CensusHarness(td, **kw)
        try:
            yield h
        finally:
            h.close()


def rows_of(snap, cls):
    return [r for r in snap["rows"] if r["reclaim_class"] == cls]


def one(snap, cls):
    found = rows_of(snap, cls)
    assert len(found) == 1, "%d rows for %s: %r" % (len(found), cls, [r["outcome"] for r in found])
    return found[0]


def by_name(snap, cls):
    return {os.path.basename(r["path"]): r["outcome"] for r in rows_of(snap, cls)}


def setup_victim(h, idle_h=100.0, running=False, cached=True, resolver=(3, "", "no restore image"), curl=(0, "200", ""),
                 unregister_rc=0, delete_rc=0):
    """One unselected role=cve-victim guest with every oracle stubbed; defaults: idle, unclaimed, IPSW cached."""
    write_bytes(h.vms / VICTIM / "config.json", 4096)
    write_bytes(h.vms / VICTIM / "disk.img", 2 * MIB)
    h.tart_list([{"Name": VICTIM, "Running": running, "Accessed": iso(NOW - idle_h * 3600), "Source": "local"},
                 {"Name": SIP_ON, "Running": False, "Accessed": iso(NOW - 500 * 3600), "Source": "local"}])
    h.lab([{"name": VICTIM, "role": "cve-victim", "macos_version": "27.2", "build": "26B5101f", "sip": "on"},
           {"name": SIP_ON, "role": "sip-dependent-verify", "macos_version": "26.5", "build": "25F71", "sip": "on"}])
    h.demand([])
    if cached:
        write_bytes(h.home / "ipsw-macos" / "27.2" / "UniversalMac_27.2_26B5101f_Restore.ipsw", 4096)
    h.on(lambda a: len(a) > 1 and a[1].endswith("appledb-resolve-ipsw.py"), resolver)
    h.on(lambda a: a[0] == "/usr/bin/curl", curl)
    h.on(lambda a: "-unregister-protected-tart-base" in a, (unregister_rc, "", "" if unregister_rc == 0 else "refused"))
    h.on(lambda a: a[:2] == ["tart", "delete"], (delete_rc, "", "" if delete_rc == 0 else "in use"))


class HostDiskCensusTests(unittest.TestCase):
    def test_kill_switch_env_config_and_dry_run_never_mutate(self):
        with census_harness() as h:
            m = h.mod
            self.assertTrue(m.reclaim_enabled())
            with patched_env(APPLEWORM_HOST_RECLAIM="0"):
                self.assertFalse(m.reclaim_enabled())
            text = h.config.read_text()
            h.config.write_text(text.replace("host_reaper:\n", "host_reaper:\n  host_reclaim: off\n", 1))
            self.assertFalse(m.reclaim_enabled())
            h.config.write_text(text)
            bak = h.installer("Install macOS A.app.bak", NOW - 2 * 86400)
            snap = m.run_host_census(now=NOW, dry_run=True)
            self.assertEqual(one(snap, "orphan-installer")["outcome"], "would-act")
            self.assertTrue(bak.exists())
            self.assertFalse(Path(m.CENSUS_SNAPSHOT).exists())
            with patched_env(APPLEWORM_HOST_RECLAIM="0"):
                row = one(m.run_host_census(now=NOW), "orphan-installer")
            self.assertEqual((row["outcome"], row["pending"]), ("would-act", True))
            self.assertTrue(bak.exists())

    def test_regenerable_cache_cleaned_only_below_floor_or_over_cap(self):
        def stub_go(h):
            cache = h.home / "Library" / "Caches" / "go-build"
            write_bytes(cache / "a" / "obj", 2 * MIB)
            h.on(lambda a: a[:3] == ["go", "env", "GOCACHE"], (0, str(cache) + "\n", ""))
            h.on(lambda a: a[:3] == ["go", "clean", "-cache"], lambda a: (shutil.rmtree(cache), (0, "", ""))[1])
            return cache

        with census_harness(free_gb=30) as h:                                    # below the 50 GB staging floor
            cache = stub_go(h)
            row = one(h.mod.run_host_census(now=NOW), "regenerable-cache")
            self.assertEqual((row["tool"], row["trigger"], row["outcome"]), ("go-build", "below-floor", "reclaimed"))
            self.assertGreaterEqual(row["reclaim_bytes"], 2 * MIB)
            self.assertFalse(cache.exists())
        with census_harness(free_gb=80) as h:                                    # above the floor and under the cap: untouched
            cache = stub_go(h)
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "regenerable-cache")["outcome"], "skipped-above-floor")
            self.assertTrue(cache.exists() and not h.called("go", "clean", "-cache"))
            h.mod.CACHE_CAP_BYTES = MIB                                          # over the cap: cleaned even above the floor
            row = one(h.mod.run_host_census(now=NOW), "regenerable-cache")
            self.assertEqual((row["trigger"], row["outcome"]), ("over-cap", "reclaimed"))
        with census_harness(free_gb=30) as h:                                    # a running `go build` blocks the clean
            cache = stub_go(h)
            h.ps_rows = [(4242, 1, 100, "/opt/homebrew/bin/go build ./...", 501, 0.0)]
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "regenerable-cache")["outcome"], "skipped-in-use")
            self.assertTrue(cache.exists())
        with census_harness(free_gb=30) as h:                                    # dry run plans, runs nothing
            cache = stub_go(h)
            self.assertEqual(one(h.mod.run_host_census(now=NOW, dry_run=True), "regenerable-cache")["outcome"], "would-act")
            self.assertTrue(cache.exists() and not h.called("go", "clean", "-cache"))
        with census_harness(free_gb=30) as h:                                    # tool missing: typed, not a failure
            write_bytes(h.home / "Library" / "Caches" / "go-build" / "a" / "obj", 2 * MIB)
            h.on(lambda a: a[:3] == ["go", "env", "GOCACHE"], (127, "", "env: go: No such file or directory"))
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "regenerable-cache")["outcome"], "tool-absent")

    def test_homebrew_cleanup_removes_cache_contents_without_touching_cellar(self):
        with census_harness() as h:
            cache = h.home / "Library" / "Caches" / "Homebrew"
            keg = h.home / "Cellar" / "krb5" / "principal"
            write_bytes(cache / "downloads" / "archive", 4096)
            write_bytes(keg, 4096)
            (cache / "keg-link").symlink_to(keg.parent, target_is_directory=True)
            h.on(lambda a: a == ["brew", "--cache"], (0, str(cache) + "\n", ""))
            row = one(h.mod.run_host_census(now=NOW), "regenerable-cache")
            self.assertEqual(row["outcome"], "reclaimed")
            self.assertTrue(cache.is_dir())
            self.assertEqual(list(cache.iterdir()), [])
            self.assertEqual(keg.read_bytes(), b"x" * 4096)
            self.assertFalse(h.called("brew", "cleanup"))

    def test_homebrew_cleanup_refuses_symlink_cache_root(self):
        with census_harness() as h:
            cache = h.home / "Library" / "Caches" / "Homebrew"
            keg = h.home / "Cellar" / "krb5" / "principal"
            write_bytes(keg, 4096)
            cache.parent.mkdir(parents=True)
            cache.symlink_to(keg.parent, target_is_directory=True)
            h.on(lambda a: a == ["brew", "--cache"], (0, str(cache) + "\n", ""))
            row = one(h.mod.run_host_census(now=NOW), "regenerable-cache")
            self.assertEqual(row["outcome"], "skipped-protected")
            self.assertEqual(keg.read_bytes(), b"x" * 4096)
            self.assertFalse(h.called("brew", "cleanup"))

    def test_failed_cache_action_backs_off_without_hiding_pending_failure(self):
        with census_harness() as h:
            cache = h.home / "Library" / "Caches" / "go-build"
            write_bytes(cache / "obj", 4096)
            h.on(lambda a: a == ["go", "env", "GOCACHE"], (0, str(cache) + "\n", ""))
            h.on(lambda a: a == ["go", "clean", "-cache"], (1, "", "permission denied"))
            first = one(h.mod.run_host_census(now=NOW), "regenerable-cache")
            self.assertEqual(first["outcome"], "failed")
            h.calls.clear()
            second = one(h.mod.run_host_census(now=NOW + 900), "regenerable-cache")
            self.assertEqual(second["outcome"], "blocked-backoff")
            self.assertTrue(second["pending"])
            self.assertEqual(second["reason"], first["reason"])
            self.assertEqual(second["retry_after_unix"], NOW + 86400)
            self.assertFalse(h.called("go", "clean", "-cache"))
            h.mod.run_host_census(now=NOW + 1800)
            ledger = [json.loads(line) for line in Path(h.mod.CENSUS_RESULTS).read_text().splitlines()]
            self.assertEqual([r["outcome"] for r in ledger if r["class"] == "regenerable-cache"],
                             ["failed", "blocked-backoff"])
            h.free_gb = 80
            self.assertEqual(one(h.mod.run_host_census(now=NOW + 2700), "regenerable-cache")["outcome"],
                             "skipped-above-floor")
            h.free_gb = 30
            self.assertEqual(one(h.mod.run_host_census(now=NOW + 3600), "regenerable-cache")["outcome"],
                             "blocked-backoff")
            h.on(lambda a: a == ["go", "clean", "-cache"], (0, "", ""))
            expired = one(h.mod.run_host_census(now=NOW + 86400), "regenerable-cache")
            self.assertEqual(expired["outcome"], "reclaimed")
            self.assertTrue(h.called("go", "clean", "-cache"))

    def test_cache_backoff_does_not_block_changed_action_or_cache_size(self):
        for changed in ("command", "size"):
            with self.subTest(changed=changed), census_harness() as h:
                cache = h.home / "Library" / "Caches" / "go-build"
                write_bytes(cache / "obj", 4096)
                h.on(lambda a: a == ["go", "env", "GOCACHE"], (0, str(cache) + "\n", ""))
                h.on(lambda a: a == ["go", "clean", "-cache"], (1, "", "permission denied"))
                h.mod.run_host_census(now=NOW)
                if changed == "command":
                    snap = json.loads(Path(h.mod.CENSUS_SNAPSHOT).read_text())
                    one(snap, "regenerable-cache")["clean_cmd"] = ["old", "clean"]
                    Path(h.mod.CENSUS_SNAPSHOT).write_text(json.dumps(snap))
                else:
                    write_bytes(cache / "new-object", 8192)
                h.calls.clear()
                h.on(lambda a: a == ["go", "clean", "-cache"], (0, "", ""))
                row = one(h.mod.run_host_census(now=NOW + 900), "regenerable-cache")
                self.assertEqual(row["outcome"], "reclaimed")
                self.assertTrue(h.called("go", "clean", "-cache"))

    def test_malformed_cache_backoff_cannot_drop_cache_rows(self):
        for malformed in (None, {}, [{"reclaim_class": "regenerable-cache", "path": []}],
                          "invalid", True, float("inf"), float("nan"), NOW + 10 * 86400):
            with self.subTest(metadata=malformed), census_harness() as h:
                cache = h.home / "Library" / "Caches" / "go-build"
                write_bytes(cache / "obj", 4096)
                h.on(lambda a: a == ["go", "env", "GOCACHE"], (0, str(cache) + "\n", ""))
                h.on(lambda a: a == ["go", "clean", "-cache"], (1, "", "permission denied"))
                snap = h.mod.run_host_census(now=NOW)
                if malformed is None or isinstance(malformed, (dict, list)):
                    snap["rows"] = malformed
                else:
                    one(snap, "regenerable-cache")["retry_after_unix"] = malformed
                Path(h.mod.CENSUS_SNAPSHOT).write_text(json.dumps(snap))
                h.on(lambda a: a == ["go", "clean", "-cache"], (0, "", ""))
                row = one(h.mod.run_host_census(now=NOW + 900), "regenerable-cache")
                self.assertEqual(row["outcome"], "reclaimed")

    def test_orphan_installer_is_quarantined_not_deleted_and_guards_hold(self):
        with census_harness() as h:
            old = NOW - 2 * 86400
            bak = h.installer("Install macOS Sequoia 15.7.9 staged.app.bak", old)
            visible = h.installer("Install macOS Tahoe.app", old)                 # the stager glob already sees this one
            busy = h.installer("Install macOS Sonoma copy", old)
            fresh = h.installer("Install macOS Fresh.app.bak", NOW - 60)
            h.on(lambda a: a[0] == "/usr/sbin/lsof" and a[-1] == str(busy), (0, "COMMAND PID USER\nInstallAssistant 9 user\n", ""))
            snap = h.mod.run_host_census(now=NOW)
            self.assertEqual(by_name(snap, "orphan-installer"), {bak.name: "quarantined", busy.name: "skipped-in-use",
                                                                 fresh.name: "skipped-recent"})
            self.assertFalse(bak.exists())
            self.assertTrue(busy.exists() and fresh.exists() and visible.exists())
            reclaim = h.root / "work" / ".reclaim"
            self.assertEqual(len(list(reclaim.glob("Install_macOS_Sequoia*"))), 1)
            entry = json.loads((reclaim / "manifest.json").read_text())[0]
            self.assertEqual((entry["class"], entry["path"]), ("orphan-installer", str(bak)))
            self.assertEqual(entry["purge_after_unix"] - entry["moved_unix"], h.mod.RECLAIM_TTL_S)
            self.assertGreaterEqual(entry["bytes"], 2 * MIB)

    def test_orphan_installer_root_owned_without_sudo_is_needs_privilege(self):
        with census_harness() as h:
            bak = h.installer("Install macOS Sequoia 15.7.9 staged.app.bak", NOW - 2 * 86400)
            h.on(lambda a: a[:3] == ["sudo", "-n", "/bin/mv"], (1, "", "sudo: a password is required"))
            with mock.patch.object(os, "rename", side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
                row = one(h.mod.run_host_census(now=NOW), "orphan-installer")
            self.assertEqual((row["outcome"], row["pending"]), ("needs-privilege", True))
            self.assertTrue(bak.exists())
            self.assertFalse((h.root / "work" / ".reclaim" / "manifest.json").exists())
        with census_harness() as h:                                              # `sudo -n` available: the move succeeds
            bak = h.installer("Install macOS Sequoia 15.7.9 staged.app.bak", NOW - 2 * 86400)
            h.on(lambda a: a[:3] == ["sudo", "-n", "/bin/mv"], lambda a: (os.replace(a[4], a[5]), (0, "", ""))[1])
            with mock.patch.object(os, "rename", side_effect=PermissionError(errno.EPERM, "Operation not permitted")):
                self.assertEqual(one(h.mod.run_host_census(now=NOW), "orphan-installer")["outcome"], "quarantined")
            self.assertFalse(bak.exists())

    def test_quarantine_is_purged_only_after_ttl(self):
        with census_harness() as h:
            m = h.mod
            reclaim = h.root / "work" / ".reclaim"
            fresh_q, expired_q = reclaim / "fresh.1", reclaim / "expired.1"
            write_bytes(fresh_q / "p", MIB)
            write_bytes(expired_q / "p", MIB)
            outside = write_bytes(h.td / "outside" / "keep", MIB)

            def entry(qpath, purge_after):
                return {"class": "orphan-installer", "path": "/Applications/Install macOS A.app.bak", "quarantine_path": str(qpath),
                        "bytes": MIB, "size_basis": "allocated", "moved_unix": int(NOW) - 100, "purge_after_unix": int(purge_after)}
            (reclaim / "manifest.json").write_text(json.dumps([entry(fresh_q, NOW + m.RECLAIM_TTL_S - 100), entry(expired_q, NOW - 10),
                                                              entry(outside.parent, NOW - 10)]))
            self.assertEqual({os.path.basename(r["path"]): r["outcome"] for r in m.purge_quarantine(NOW, False)},
                             {"expired.1": "would-act", "outside": "skipped-protected"})
            self.assertTrue(expired_q.exists())
            self.assertEqual({os.path.basename(r["path"]): r["outcome"] for r in m.purge_quarantine(NOW, True)},
                             {"expired.1": "purged", "outside": "skipped-protected"})
            self.assertFalse(expired_q.exists())
            self.assertTrue(fresh_q.exists() and outside.exists())               # unexpired and out-of-tree entries survive
            self.assertEqual([e["quarantine_path"] for e in m.manifest_load()], [str(fresh_q)])
            stuck = reclaim / "stuck.1"                                          # no privilege: kept in the manifest, retried
            write_bytes(stuck / "p", MIB)
            m.manifest_save([entry(stuck, NOW - 10)])
            h.on(lambda a: a[:3] == ["sudo", "-n", "/bin/rm"], (1, "", "sudo: a password is required"))
            with mock.patch.object(shutil, "rmtree", side_effect=PermissionError(errno.EACCES, "Permission denied")):
                self.assertEqual([r["outcome"] for r in m.purge_quarantine(NOW, True)], ["needs-privilege"])
            self.assertTrue(stuck.exists())
            self.assertEqual([e["quarantine_path"] for e in m.manifest_load()], [str(stuck)])

    def test_tart_stub_removed_only_when_unlisted_small_idle_and_unprotected(self):
        with census_harness() as h:
            m = h.mod
            m.TART_STUB_MAX_BYTES = MIB
            stub = h.tart_vm("appleworm-vm-375")
            survivors = [h.tart_vm("appleworm-vm-777", disk=True), h.tart_vm("appleworm-vm-888", size=2 * MIB), h.tart_vm("appleworm-vm-999", mtime=NOW - 60),
                         h.tart_vm(SIP_ON), h.tart_vm("appleworm-vm-555"), h.tart_vm("appleworm-vm-111", disk=True)]
            h.ps_rows = [(777, 1, 100, "/opt/homebrew/bin/tart run --no-graphics appleworm-vm-555", 501, 0.0)]
            h.tart_list([{"Name": "appleworm-vm-111", "Running": False, "Accessed": iso(NOW - 3600), "Source": "local"}])
            h.lab([])
            snap = m.run_host_census(now=NOW)
            self.assertEqual({r["vm"]: r["outcome"] for r in rows_of(snap, "tart-stub")},
                             {"appleworm-vm-375": "removed", "appleworm-vm-777": "skipped-has-disk-image", "appleworm-vm-888": "skipped-over-size-cap",
                              "appleworm-vm-999": "skipped-recent", SIP_ON: "skipped-protected", "appleworm-vm-555": "skipped-running"})
            self.assertFalse(stub.exists())
            self.assertTrue(all(p.exists() for p in survivors))
            self.assertEqual(one(snap, "tart-vm")["vm"], "appleworm-vm-111")           # a listed VM is an info row, never a stub
            row = {"path": str(h.td / "outside"), "reclaim_class": "tart-stub", "bytes": 0}
            self.assertEqual(m.act_remove(row, NOW)["outcome"], "failed")         # deletion is confined to the reclaim roots
        with census_harness() as h:                                              # no authoritative `tart list`: fail closed
            stub = h.tart_vm("appleworm-vm-375")
            h.on(lambda a: a[:3] == ["tart", "list", "--format"], (1, "", "tart: broken"))
            self.assertEqual(rows_of(h.mod.run_host_census(now=NOW), "tart-stub"), [])
            self.assertTrue(stub.exists())

    def test_unleased_base_is_released_only_when_unclaimed_idle_and_reobtainable(self):
        with census_harness() as h:                                              # default: act, unregister first, then delete
            setup_victim(h)
            row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
            self.assertEqual((row["outcome"], row["ipsw_cached"], row["reobtainable"]), ("released", True, True))
            steps = [c for c in h.calls if "-unregister-protected-tart-base" in c or c[:2] == ["tart", "delete"]]
            self.assertEqual(len(steps), 2)
            self.assertIn("-unregister-protected-tart-base", steps[0])            # tart-guard refuses to delete a protected base
            self.assertIn(VICTIM, steps[0])
            self.assertEqual(steps[1], ["tart", "delete", VICTIM])
        with census_harness() as h:                                              # dry run / kill switch: planned only
            setup_victim(h)
            with patched_env(APPLEWORM_HOST_RECLAIM="0"):
                row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
            self.assertEqual((row["outcome"], row["pending"]), ("would-act", True))
            self.assertFalse(h.called("tart", "delete") or any("-unregister-protected-tart-base" in c for c in h.calls))
        with census_harness() as h:                                              # a terminal package is not a claim
            setup_victim(h)
            h.package("pkgA", status="sent", required_base=VICTIM)
            h.package("pkgB", status="non-viable", required_build="26B5101f")
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "tart-unleased-base")["outcome"], "released")
        with census_harness() as h:                                              # cached IPSW absent, resolver+CDN serve it
            setup_victim(h, cached=False, resolver=(0, "https://cdn.example/x.ipsw\tabc\n", ""))
            row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
            self.assertEqual((row["outcome"], row["ipsw_cached"], row["reobtainable"]), ("released", False, True))
        with census_harness() as h:                                              # a selected SIP base is never a candidate
            setup_victim(h)
            h.lab([{"name": SIP_ON, "role": "cve-victim", "macos_version": "26.5", "build": "25F71", "sip": "on"}])
            snap = h.mod.run_host_census(now=NOW)
            self.assertEqual(rows_of(snap, "tart-unleased-base"), [])
            self.assertFalse(h.called("tart", "delete"))

    def test_claimed_idle_base_is_never_released_and_is_typed_claim_idle(self):
        for pkg in ({"status": "hold", "required_base": VICTIM}, {"status": "draft", "required_build": "26b5101F"}):
            with census_harness() as h:
                setup_victim(h)
                h.package("pkgA", blocker_class="sip-on-proof", owner="autonomous", next_action="replay the PoC on the victim guest", **pkg)
                row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
                self.assertEqual((row["outcome"], row["pending"]), ("claim-idle", False))
                claim = row["claims"][0]
                self.assertEqual((claim["package"], claim["status"], claim["blocker_class"], claim["owner"]),
                                 ("pkgA", pkg["status"], "sip-on-proof", "autonomous"))
                self.assertIn("replay", claim["next_action"])
                self.assertFalse(h.called("tart", "delete") or any("-unregister-protected-tart-base" in c for c in h.calls))
        with census_harness() as h:                                              # claimed but used 10 h ago: not idle, nothing to say
            setup_victim(h, idle_h=10)
            h.package("pkgA", status="hold", required_base=VICTIM)
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "tart-unleased-base")["outcome"], "kept-recently-accessed")

    def test_unleased_base_kept_when_recent_running_demanded_or_irreversible(self):
        def run(h):
            row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
            self.assertFalse(h.called("tart", "delete"), "a kept base must never reach tart delete")
            return row

        with census_harness() as h:
            setup_victim(h, idle_h=10)
            self.assertEqual(run(h)["outcome"], "kept-recently-accessed")
            self.assertEqual(h.mod.TART_UNLEASED_IDLE_H, 48)
        with census_harness() as h:
            setup_victim(h, running=True)
            self.assertEqual(run(h)["outcome"], "skipped-running")
        with census_harness() as h:                                              # a live appleworm-mem process names the base
            setup_victim(h)
            h.ps_rows = [(31, 1, 100, "/Users/x/bin/appleworm-mem verify-vm -base %s -run poc" % VICTIM, 501, 0.0)]
            self.assertEqual(run(h)["outcome"], "skipped-running")
        with census_harness() as h:                                              # typed lab-base-absent demand
            setup_victim(h)
            h.demand([{"build": "26B5101f", "typed": True, "lead_count": 2}])
            self.assertEqual(run(h)["outcome"], "skipped-leased")
        with census_harness() as h:                                              # demand oracle down: fail closed
            setup_victim(h)
            h.demand("fail")
            self.assertEqual(run(h)["outcome"], "skipped-oracle-unavailable")
        with census_harness() as h:                                              # not cached, resolver has no image: irreversible
            setup_victim(h, cached=False)
            row = run(h)
            self.assertEqual((row["outcome"], row["ipsw_cached"], row["pending"]), ("irreversible-keep", False, False))
            self.assertFalse(any("-unregister-protected-tart-base" in c for c in h.calls))
        with census_harness() as h:                                              # resolver URL but the CDN 404s
            setup_victim(h, cached=False, resolver=(0, "https://cdn.example/x.ipsw\tabc\n", ""), curl=(0, "404", ""))
            self.assertEqual(run(h)["outcome"], "irreversible-keep")
        with census_harness() as h:                                              # resolver prints a non-URL row
            setup_victim(h, cached=False, resolver=(0, "27.2/26B5101f\tfull-installer\t\n", ""))
            self.assertEqual(run(h)["outcome"], "irreversible-keep")

    def test_release_failures_never_delete_and_restore_the_registration(self):
        with census_harness() as h:                                              # unregister refused: no delete
            setup_victim(h, unregister_rc=1)
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "tart-unleased-base")["outcome"], "failed")
            self.assertFalse(h.called("tart", "delete"))
        with census_harness() as h:                                              # delete fails after unregister: config restored
            setup_victim(h, delete_rc=1)
            before = h.config.read_text()

            def unregister(argv):
                h.config.write_text(before + "# unregistered\n")
                return 0, "", ""
            h.on(lambda a: "-unregister-protected-tart-base" in a, unregister)
            row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
            self.assertEqual(row["outcome"], "failed")
            self.assertIn("registration restored", row["reason"])
            self.assertEqual(h.config.read_text(), before)

    def test_rotated_logs_gzip_then_expire_and_live_logs_are_info_only(self):
        with census_harness() as h:
            m = h.mod
            m.LOG_BLOAT_BYTES = m.ROTATED_MIN_GZIP_BYTES = 64 * 1024
            real = h.real_run
            h.on(lambda a: a[0] == "/usr/bin/gzip", lambda a: real(a, 60))      # real gzip, confined to the temp logs dir
            logs = h.root / "logs"
            kb = 256 * 1024
            files = {
                "operator-review.err.rotated-20261009T152546Z": write_bytes(logs / "operator-review.err.rotated-20261009T152546Z", kb, NOW - 7200),
                "x.log.1": write_bytes(logs / "x.log.1", kb, NOW - 7200),
                "young.err.rotated-20261016T000000Z": write_bytes(logs / "young.err.rotated-20261016T000000Z", kb, NOW - 60),
                "held.err.rotated-20261015T000000Z": write_bytes(logs / "held.err.rotated-20261015T000000Z", kb, NOW - 7200),
                "twin.err.rotated-20261014T000000Z": write_bytes(logs / "twin.err.rotated-20261014T000000Z", kb, NOW - 7200),
                "live.log": write_bytes(logs / "live.log", kb, NOW - 5 * 86400),
            }
            twin_gz = write_bytes(logs / "twin.err.rotated-20261014T000000Z.gz", 10, NOW - 86400)
            old_gz = write_bytes(logs / "old.err.rotated-20260101T000000Z.gz", 4096, NOW - 30 * 86400)
            new_gz = write_bytes(logs / "new.err.rotated-20261016T000000Z.gz", 4096, NOW - 2 * 86400)
            plain_gz = write_bytes(logs / "plain.log.gz", 4096, NOW - 30 * 86400)   # not a rotation name: never retention-deleted
            h.on(lambda a: a[0] == "/usr/sbin/lsof" and a[-1] == str(files["held.err.rotated-20261015T000000Z"]), (0, "COMMAND PID\nafl 5 user\n", ""))
            snap = m.run_host_census(now=NOW)
            self.assertEqual(by_name(snap, "rotated-log"), {
                "operator-review.err.rotated-20261009T152546Z": "gzipped", "x.log.1": "gzipped",
                "young.err.rotated-20261016T000000Z": "skipped-recent", "held.err.rotated-20261015T000000Z": "skipped-in-use",
                "twin.err.rotated-20261014T000000Z": "skipped-gz-exists", "old.err.rotated-20260101T000000Z.gz": "removed"})
            for gone in ("operator-review.err.rotated-20261009T152546Z", "x.log.1"):
                self.assertTrue(Path(str(files[gone]) + ".gz").exists() and not files[gone].exists())
            self.assertFalse(old_gz.exists())
            self.assertTrue(new_gz.exists() and plain_gz.exists() and twin_gz.read_bytes() == b"x" * 10)
            self.assertEqual(by_name(snap, "log-bloat"), {"live.log": "report-only"})   # INFO only, even idle for days
            self.assertTrue(files["live.log"].exists() and files["young.err.rotated-20261016T000000Z"].exists())
            self.assertFalse(any(c[0] == "/usr/bin/gzip" and c[-1].endswith("live.log") for c in h.calls))

    def test_cycle_scratch_removed_only_for_finished_unreferenced_cycles(self):
        with census_harness() as h:
            m = h.mod
            leads = h.root / "work" / "leads"

            def run_tmp(lead, cycle, age):
                tmp = write_bytes(leads / lead / "runs" / cycle / "tmp" / "big.bin", MIB).parent
                os.utime(tmp, (NOW - age, NOW - age))
                return tmp
            m.CYCLE_SCRATCH_MIN_BYTES = MIB // 2
            OLD = 7 * 3600                                                       # past the 6 h floor
            busy = run_tmp("leadG", "cycle-8-800", OLD)
            tiny = write_bytes(leads / "leadH" / "runs" / "cycle-10-1000" / "tmp" / "s", 10).parent
            os.utime(tiny, (NOW - OLD, NOW - OLD))
            h.on(lambda a: a[0] == "/usr/sbin/lsof" and a[-1] == str(busy), (0, "COMMAND PID\nverify 5 user\n", ""))
            done = run_tmp("leadA", "cycle-1-100", OLD)
            live = run_tmp("leadA", "cycle-9-900", OLD)
            fb_ref = run_tmp("leadB", "cycle-2-200", OLD)
            pkg_ref = run_tmp("leadC", "cycle-3-300", OLD)
            proc = run_tmp("leadD", "cycle-4-400", OLD)
            young = run_tmp("leadE", "cycle-5-500", 60)
            evidence = write_bytes(leads / "leadA" / "evidence" / "keep.txt", 10)
            notes = write_bytes(leads / "leadA" / "runs" / "cycle-1-100" / "notes.txt", 10)
            learning = h.root / "data" / "learning"
            learning.mkdir(parents=True)
            (learning / "leases.json").write_text(json.dumps({"leadA": {"worker": "cycle-9-900", "unix": int(NOW) - 10, "ttl": 1800}}))
            (learning / "feedback.jsonl").write_text(json.dumps({"kind": "observation", "input": "work/leads/leadB/runs/cycle-2-200/tmp/s.bin"}) + "\n")
            h.package("pkgC", status="hold", path="work/leads/leadC/runs/cycle-3-300/tmp/poc")
            h.ps_rows = [(31, 1, 100, "./bin/appleworm-mem verify-vm -poc work/leads/leadD/runs/cycle-4-400/tmp/sample -run x", 501, 0.0)]
            snap = m.run_host_census(now=NOW)
            self.assertEqual({r["run"]: r["outcome"] for r in rows_of(snap, "cycle-scratch")}, {
                "cycle-1-100": "removed", "cycle-9-900": "skipped-running", "cycle-2-200": "skipped-referenced",
                "cycle-3-300": "skipped-referenced", "cycle-4-400": "skipped-running", "cycle-5-500": "skipped-recent",
                "cycle-8-800": "skipped-in-use", "cycle-10-1000": "skipped-small"})
            self.assertFalse(done.exists())
            self.assertTrue(all(p.exists() for p in (live, fb_ref, pkg_ref, proc, young, busy, tiny, evidence, notes)))
            # Regression (M2 2026-10-17): leases.json readable but empty / not keyed by run dir must NOT shorten the age
            # floor. A 2 h old tmp can belong to a cycle still inside the hunter's 4 h CYCLE_TIMEOUT_MS.
            (learning / "leases.json").write_text("{}")
            run_tmp("leadF", "cycle-6-600", 2 * 3600)
            run_tmp("leadF", "cycle-7-700", 7 * 3600)
            outcomes = {r["run"]: r["outcome"] for r in rows_of(m.run_host_census(now=NOW), "cycle-scratch")}
            self.assertEqual((outcomes["cycle-6-600"], outcomes["cycle-7-700"]), ("skipped-recent", "removed"))

    def test_trash_ledger_ipsw_and_vm_rows_are_info_only(self):
        with census_harness(free_gb=1) as h:                                     # even in a disk crisis none of this is touched
            m = h.mod
            m.LEDGER_BLOAT_BYTES = 64 * 1024
            trash = h.home / ".Trash"
            vm = trash / "appleworm-manual-booksthumb"
            write_bytes(vm / "config.json", 4096)
            write_bytes(vm / "disk.img", 2 * MIB)
            write_bytes(trash / "other" / "x", MIB)
            write_bytes(h.home / "ipsw-macos" / "26.6" / "UniversalMac_26.6_25G72_Restore.ipsw", 2 * MIB)
            ledger = write_bytes(h.root / "data" / "hunt_events.jsonl", 256 * 1024)
            before = sorted(str(p) for p in trash.rglob("*"))
            snap = m.run_host_census(now=NOW)
            pending = one(snap, "trash-pending")
            self.assertEqual((pending["outcome"], pending["action"], pending["entries"]), ("info", "none", 2))
            self.assertGreaterEqual(pending["bytes"], 3 * MIB)
            self.assertEqual((one(snap, "tart-vm-in-trash")["vm"], one(snap, "tart-vm-in-trash")["outcome"]), ("appleworm-manual-booksthumb", "info"))
            self.assertEqual(one(snap, "ipsw-cache")["outcome"], "info")
            self.assertEqual((one(snap, "ledger-bloat")["outcome"], one(snap, "ledger-bloat")["action"]), ("report-only", "none"))
            self.assertEqual(sorted(str(p) for p in trash.rglob("*")), before)
            self.assertEqual(ledger.stat().st_size, 256 * 1024)
            self.assertEqual(snap["totals"]["waste_pending_bytes"], 0)           # info rows never count as reclaimable waste
            self.assertFalse(any(".Trash" in " ".join(c) for c in h.calls))

    def test_vm_size_counts_apfs_private_bytes_not_logical(self):
        if sys.platform != "darwin":
            self.skipTest("APFS accounting is macOS-only")
        mod = import_host_reaper("host_reaper_apfs_size")
        with tempfile.TemporaryDirectory() as td:
            base, clone = Path(td) / "base" / "disk.img", Path(td) / "clone" / "disk.img"
            base.parent.mkdir()
            clone.parent.mkdir()
            base.write_bytes(os.urandom(8 * MIB))
            if subprocess.run(["/bin/cp", "-c", str(base), str(clone)], capture_output=True).returncode != 0:
                self.skipTest("volume cannot clone files")
            size = mod.sized(td)
            self.assertEqual(size["size_basis"], "apfs-private")
            self.assertEqual(size["logical_bytes"], 16 * MIB)
            self.assertLess(size["bytes"], size["logical_bytes"])               # shared extents are not double counted

    def test_recent_verify_vm_use_in_the_feedback_ledger_keeps_a_base(self):
        with census_harness() as h:
            setup_victim(h)                                                      # tart's Accessed stamp says idle 100 h
            ledger = h.root / "data" / "learning" / "feedback.jsonl"
            ledger.parent.mkdir(parents=True)

            def use(unix, lead="verify-vm:" + VICTIM):
                return json.dumps({"kind": "action", "lead": lead, "unix": int(unix)}) + "\n"
            ledger.write_text(use(NOW - 3600, lead="verify-vm:some-other-base") + "not json " + VICTIM + "\n" + use(NOW - 3600))
            row = one(h.mod.run_host_census(now=NOW), "tart-unleased-base")
            self.assertEqual((row["outcome"], row["last_verify_vm_unix"]), ("kept-recently-accessed", int(NOW) - 3600))
            self.assertFalse(h.called("tart", "delete"))
            ledger.write_text(use(NOW - 100 * 3600))                             # last used 100 h ago: genuinely idle
            self.assertEqual(one(h.mod.run_host_census(now=NOW), "tart-unleased-base")["outcome"], "released")

    def test_installer_in_an_overridden_app_dir_is_still_stager_visible(self):
        with census_harness() as h:
            alt = h.td / "alt-apps"
            visible = write_bytes(alt / "Install macOS Z.app" / "Contents" / "p", MIB).parents[1]
            orphan = write_bytes(alt / "Install macOS Z.app.bak" / "Contents" / "p", MIB).parents[1]
            for d in (visible, orphan):
                os.utime(d, (NOW - 2 * 86400,) * 2)
            with patched_env(APPLEWORM_FULL_INSTALLER_APP_DIRS=str(alt)):
                snap = h.mod.run_host_census(now=NOW, dry_run=True)
            self.assertEqual(by_name(snap, "orphan-installer"), {orphan.name: "would-act"})

    def test_age_gc_never_collects_the_reclaim_quarantine(self):
        with census_harness() as h:
            (h.root / "work" / ".reclaim").mkdir()
            (h.root / "work" / "lead-a").mkdir()
            self.assertEqual([os.path.basename(p) for p, _ in h.mod.work_dirs_by_mtime()], ["lead-a"])

    def test_census_thread_starts_once_per_interval(self):
        with census_harness() as h:
            m, started = h.mod, []
            m._census_body = lambda: started.append(1)
            m._CENSUS.update({"thread": None, "last": 1000.0})
            self.assertFalse(m.maybe_start_host_census(1000.0 + m.CENSUS_INTERVAL_S - 1))
            self.assertTrue(m.maybe_start_host_census(1000.0 + m.CENSUS_INTERVAL_S + 1))
            m._CENSUS["thread"].join(5)
            self.assertEqual(started, [1])
            self.assertFalse(m.maybe_start_host_census(1000.0 + m.CENSUS_INTERVAL_S + 2))     # inside the new interval

    def test_hung_census_child_is_killed_at_deadline_and_typed(self):
        with census_harness() as h:
            m = h.mod
            m.CENSUS_DEADLINE_S, m.CENSUS_KILL_GRACE_S = 1, 0
            m.census_child_argv = lambda: [sys.executable, "-c", "import time; time.sleep(60)"]
            m.census_phase("census_trash")
            t0 = time.time()
            m._census_body()
            self.assertLess(time.time() - t0, 30)
            rows = [json.loads(x) for x in Path(m.CENSUS_RESULTS).read_text().splitlines()]
            self.assertEqual([(r["class"], r["outcome"], r["phase"].split(" ", 1)[1]) for r in rows],
                             [("census-run", "timeout", "census_trash")])

    def test_healthy_census_child_records_no_run_row(self):
        with census_harness() as h:
            m = h.mod
            m.CENSUS_DEADLINE_S, m.CENSUS_KILL_GRACE_S = 5, 0
            m.census_child_argv = lambda: [sys.executable, "-c", "pass"]
            m._census_body()
            self.assertFalse(Path(m.CENSUS_RESULTS).exists())
            m.census_child_argv = lambda: [sys.executable, "-c", "import sys; sys.exit(2)"]
            m._census_body()
            rows = [json.loads(x) for x in Path(m.CENSUS_RESULTS).read_text().splitlines()]
            self.assertEqual([(r["class"], r["outcome"]) for r in rows], [("census-run", "failed")])

    def test_census_cli_lock_prevents_overlap_and_unlocked_run_publishes(self):
        import fcntl
        with census_harness() as h:
            m = h.mod
            m.CENSUS_DEADLINE_S = 0                                   # no SIGALRM inside the test process
            os.makedirs(os.path.dirname(m.CENSUS_LOCK), exist_ok=True)
            holder = open(m.CENSUS_LOCK, "a")
            fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            # flock is per open-file-description; the cli opens its own, so a held lock refuses the second census
            self.assertEqual(m.census_cli(["--census", "--quiet"]), 4)
            self.assertFalse(Path(m.CENSUS_SNAPSHOT).exists())
            holder.close()
            self.assertEqual(m.census_cli(["--census", "--quiet"]), 0)
            self.assertTrue(Path(m.CENSUS_SNAPSHOT).exists())
            self.assertTrue(Path(m.CENSUS_PHASE).read_text().strip().endswith(" done"))

    def test_census_self_deadline_records_typed_timeout(self):
        with census_harness() as h:
            m, exits = h.mod, []
            m.census_phase("apply_row:orphan-installer:/x")
            real_exit = m.os._exit
            m.os._exit = exits.append
            try:
                m._census_alarm(14, None)
            finally:
                m.os._exit = real_exit
            self.assertEqual(exits, [3])
            row = json.loads(Path(m.CENSUS_RESULTS).read_text().splitlines()[-1])
            self.assertEqual((row["outcome"], row["phase"].split(" ", 1)[1]), ("timeout", "apply_row:orphan-installer:/x"))

    def test_open_hold_statuses_claim_a_guest_and_finished_ones_do_not(self):
        with census_harness() as h:
            for i, status in enumerate(("hold", "not-ready", "draft", "submit-ready", "triage-ready", "sent", "suppressed", "non-viable")):
                h.package("p%d-%s" % (i, status), status=status, required_base=VICTIM)
            claimed = {c["status"] for c in h.mod.package_claims(VICTIM, "26B5101f")}
            self.assertEqual(claimed, {"hold", "not-ready", "draft"})

    def test_snapshot_result_rows_and_cli(self):
        with census_harness() as h:
            m = h.mod
            with patched_env(APPLEWORM_HOST_RECLAIM="0"):
                bak = h.installer("Install macOS Sequoia 15.7.9 staged.app.bak", NOW - 2 * 86400)
                snap = m.run_host_census(now=NOW)
                row = one(snap, "orphan-installer")
                self.assertEqual((snap["enabled"], row["outcome"], row["pending"]), (False, "would-act", True))
                self.assertGreater(snap["totals"]["waste_pending_bytes"], 0)
                published = json.loads(Path(m.CENSUS_SNAPSHOT).read_text())
                for key in ("reclaim_class", "path", "bytes", "logical_bytes", "size_basis", "action", "outcome", "reclaim_bytes", "pending"):
                    self.assertIn(key, published["rows"][0])
                results = [json.loads(x) for x in Path(m.CENSUS_RESULTS).read_text().splitlines()]
                self.assertEqual([(x["class"], x["outcome"], x["path"]) for x in results], [("orphan-installer", "would-act", str(bak))])
                m.run_host_census(now=NOW + 60)                                  # unchanged outcome: no duplicate result row
                self.assertEqual(len(Path(m.CENSUS_RESULTS).read_text().splitlines()), 1)
        with census_harness() as h:
            bak = h.installer("Install macOS Sequoia 15.7.9 staged.app.bak", NOW - 2 * 86400)
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                self.assertEqual(h.mod.census_cli(["--census", "--dry-run"]), 0)
            doc = json.loads(buf.getvalue())
            self.assertEqual((doc["dry_run"], one(doc, "orphan-installer")["outcome"]), (True, "would-act"))
            self.assertTrue(bak.exists() and not Path(h.mod.CENSUS_SNAPSHOT).exists())


if __name__ == "__main__":
    unittest.main()

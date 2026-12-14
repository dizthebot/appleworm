#!/usr/bin/env python3
import importlib.util
import subprocess
from pathlib import Path
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("sync_variant_targets_from_advisories.py")


def load_module():
    spec = importlib.util.spec_from_file_location("sync_variant_targets_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_resolve_and_persist_accepts_real_ipsw_row():
    mod = load_module()
    completed = subprocess.CompletedProcess(
        ["resolver"], 0, stdout="26.7.1/25G241\thttps://example.test/UniversalMac_26.7.1_25G241_Restore.ipsw\tsha\n", stderr=""
    )
    with patch.object(mod.subprocess, "run", return_value=completed):
        pair, err = mod.resolve_and_persist("26.7.1")
    assert pair == "26.7.1/25G241"
    assert err == ""


def test_resolve_and_persist_accepts_full_installer_source_row():
    mod = load_module()
    completed = subprocess.CompletedProcess(
        ["resolver"], 0, stdout="26.7.1/25G241\tfull-installer\t\n", stderr=""
    )
    with patch.object(mod.subprocess, "run", return_value=completed):
        pair, err = mod.resolve_and_persist("26.7.1")
    assert pair == "26.7.1/25G241"
    assert err == ""


def _run_main(mod, completed, argv=("--json",)):
    saved = {}
    with patch.object(mod, "advisory_versions", return_value=[("14.8.8", "macOS Sonoma 14.8.8", "27 Jul 2026")]), \
         patch.object(mod, "known_versions", return_value=set()), \
         patch.object(mod, "load_no_restore_ledger", return_value={}), \
         patch.object(mod, "save_no_restore_ledger", side_effect=lambda e: saved.update(e)), \
         patch.object(mod.subprocess, "run", return_value=completed), \
         patch.object(mod.sys, "argv", ["sync"] + list(argv)):
        rc = mod.main()
    return rc, saved


def test_main_types_resolver_no_serving_producer_exit_as_no_restore_image():
    # Live 2026-12-14: the resolver exits 4 ("no AppleDB restore IPSW or Apple full installer serves macOS
    # 14.8.8") for delta-only Sonoma/Sequoia updates. Classification must key off that typed exit code, not
    # the message wording, or the overseer retries an unfixable gap every pass.
    mod = load_module()
    completed = subprocess.CompletedProcess(
        ["resolver"], 4, stdout="", stderr="appledb-resolve: no AppleDB restore IPSW or Apple full installer serves macOS 14.8.8")
    rc, saved = _run_main(mod, completed)
    assert rc == 0
    assert "14.8.8" in saved


def test_main_does_not_classify_no_restore_image_from_message_text():
    mod = load_module()
    completed = subprocess.CompletedProcess(
        ["resolver"], 1, stdout="", stderr="appledb-resolve: AppleDB publishes no macOS restore image for build X")
    rc, saved = _run_main(mod, completed)
    assert rc == 2
    assert saved == {}


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("PASS scripts/test_sync_variant_targets_from_advisories.py")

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


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("PASS scripts/test_sync_variant_targets_from_advisories.py")

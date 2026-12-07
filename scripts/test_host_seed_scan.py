#!/usr/bin/env python3
"""Host update scans must distinguish unavailable status from a current host."""
import contextlib
import importlib.util
import io
from pathlib import Path
import runpy
import subprocess
import sys
import unittest
from unittest.mock import patch

SOURCE = Path(__file__).with_name("self_audit.py")


def load_monitor():
    spec = importlib.util.spec_from_file_location("host_seed_scan_under_test", SOURCE)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class HostSeedScanTests(unittest.TestCase):
    def test_failed_scan_preserves_known_outstanding_update(self):
        mod = load_monitor()
        previous = {"ts": 1, "host_version": "27.2", "host_build": "26B118",
                    "offer_label": "macOS 27.3 Beta", "offer_build": "26C5035r"}
        failed = subprocess.CompletedProcess([], 1, "Finding available software\n", "Network unavailable\n")
        with patch.object(mod.subprocess, "run", return_value=failed):
            level, _, _, _, cache = mod.host_seed_freshness(
                {"host_seed": previous}, 1_000_000, host_fn=lambda: ("27.2", "26B118"))
        self.assertEqual(level, "WARN", "a failed scan must not clear a known update warning")
        self.assertEqual(cache, previous, "failure must not replace evidence or advance its timestamp")

    def test_failed_scan_with_partial_label_is_unavailable(self):
        mod = load_monitor()
        failed = subprocess.CompletedProcess([], 1, "* Label: macOS 27.3 Beta-26C5035r\n", "Scan failed\n")
        with patch.object(mod.subprocess, "run", return_value=failed):
            self.assertIsNone(mod.softwareupdate_list_raw())

    def run_label_cli(self, result):
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", [str(SOURCE), "--host-seed-offer-label"]), \
                patch("subprocess.run", return_value=result), \
                contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as exited:
                runpy.run_path(str(SOURCE), run_name="__main__")
        return exited.exception.code, stdout.getvalue(), stderr.getvalue()

    def test_label_cli_reports_scan_failure_separately_from_current(self):
        code, stdout, stderr = self.run_label_cli(subprocess.CompletedProcess([], 1, "", "Network unavailable"))
        self.assertNotEqual(code, 0)
        self.assertEqual(stdout, "")
        self.assertIn("failed", stderr.lower())

    def test_label_cli_preserves_successful_scan_results(self):
        for output, expected in [
            ("No new software available.\n", ""),
            ("* Label: macOS 27.3 Beta-26C5035r\n", "macOS 27.3 Beta-26C5035r\n"),
            ("* Label: Command Line Tools for Xcode 27.2-27.2\n", ""),
        ]:
            with self.subTest(output=output):
                code, stdout, stderr = self.run_label_cli(subprocess.CompletedProcess([], 0, output, ""))
                self.assertEqual((code, stdout, stderr), (0, expected, ""))


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for scripts/packer_stall_evidence.py (run: python3 scripts/test_packer_stall_evidence.py)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "packer_stall_evidence.py")
PFX = "packer-plugin-tart_v1.21.0_x5.0_darwin_arm64 plugin:"


def click(ts, pat):
    return f"2026/12/14 {ts} {PFX} \U0001F5B1️ Clicking at '{pat}'s center (1834, 1322) ..."


def obs(ts, text):
    return f"2026/12/14 {ts} {PFX} \U0001F4AC Observed '{text}' with confidence 1.000000"


def noise(ts):
    return [
        f"2026/12/14 {ts} {PFX} ⏱️ Framebuffer update timed out after 30s. Moving mouse to trigger update",
        f"2026/12/14 {ts} {PFX} \U0001F4E1 Requesting full frame buffer update for 2400x1600",
    ]


def run_evidence(lines=None, path=None):
    tmp = None
    if path is None:
        tmp = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8")
        tmp.write("\n".join(lines) + "\n")
        tmp.close()
        path = tmp.name
    try:
        proc = subprocess.run([sys.executable, SCRIPT, path], capture_output=True, text=True)
    finally:
        if tmp:
            os.unlink(tmp.name)
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout.strip().splitlines()
    assert len(out) == 1, proc.stdout
    return json.loads(out[0])


SIRI = ["Siri", "Enable Ask Siri", "Continue"]


class EvidenceTests(unittest.TestCase):
    def test_drift_same_screen_twice_then_noise(self):
        lines = [obs("05:41:40", "Accessibility"), click("05:41:52", "^Set Up Later$")]
        lines += [obs("05:42:04", t) for t in SIRI]
        lines += [obs("05:42:20", t) for t in SIRI]
        for i in range(5):
            lines += noise(f"05:5{i}:35")
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "setup-screen-drift")
        self.assertEqual(ev["phase"], "setup-assistant")
        self.assertEqual(ev["last_click"], "^Set Up Later$")
        self.assertEqual(ev["frames_after_last_click"], 2)
        self.assertEqual(ev["last_screen_repeats"], 2)
        self.assertEqual(ev["last_screen"], SIRI)

    def test_desktop_phase_is_vnc_stall(self):
        lines = [obs("05:00:00", "Finder"), click("05:00:10", "^Get Started$")]
        lines += [obs("05:00:20", t) for t in SIRI] + [obs("05:00:40", t) for t in SIRI]
        ev = run_evidence(lines)
        self.assertEqual(ev["phase"], "desktop")
        self.assertEqual(ev["kind"], "vnc-stall")

    def test_click_then_no_batches(self):
        ev = run_evidence([obs("05:00:00", "Siri"), click("05:00:10", "^Continue$")] + noise("05:15:10"))
        self.assertEqual(ev["kind"], "vnc-stall")
        self.assertEqual(ev["frames_after_last_click"], 0)
        self.assertEqual(ev["last_screen_repeats"], 0)
        self.assertEqual(ev["last_screen"], [])

    def test_single_batch_after_click(self):
        lines = [click("05:00:10", "^Continue$")] + [obs("05:00:20", t) for t in SIRI]
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "vnc-stall")
        self.assertEqual(ev["frames_after_last_click"], 1)
        self.assertEqual(ev["last_screen_repeats"], 1)

    def test_changing_screens_are_not_repeats(self):
        lines = [click("05:00:10", "^Continue$")]
        lines += [obs("05:00:20", "Siri"), obs("05:00:40", "Analytics")]
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "vnc-stall")
        self.assertEqual(ev["frames_after_last_click"], 2)
        self.assertEqual(ev["last_screen_repeats"], 1)

    def test_caps_and_truncation(self):
        lines = [click("05:00:10", "^Continue$")]
        for ts in ("05:00:20", "05:00:40"):
            lines += [obs(ts, f"t{i}") for i in range(60)]
            lines += [obs(ts, "x" * 500)]
        ev = run_evidence(lines)
        self.assertEqual(len(ev["last_screen"]), 40)
        self.assertTrue(all(len(t) <= 200 for t in ev["last_screen"]))

    def test_unreadable_log(self):
        ev = run_evidence(path="/nonexistent/packer.log")
        self.assertEqual(ev["kind"], "vnc-stall")
        self.assertIn("error", ev)


if __name__ == "__main__":
    unittest.main()

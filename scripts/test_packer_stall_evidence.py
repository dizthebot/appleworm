#!/usr/bin/env python3
"""Tests for scripts/packer_stall_evidence.py (run: python3 scripts/test_packer_stall_evidence.py)."""
import datetime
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
    # Live 26.5/25F71 Siri frames: the menu-bar clock is OCR'd in every frame and ticks between the two
    # deliveries of the same stuck screen, so exact text-set equality never saw a repeat.
    SIRI_LIVE = [
        "Siri", "Siri helps you get things done just by asking. Siri can also",
        "make suggestions before you ask in apps, search and", "keyboards.", "Enable Ask Siri",
        "Apple stores transcripts of your interactions with Siri and may review a subset of",
        "Apple Account. About Siri, Dictation & Privacy...", "Continue",
    ]

    def test_drift_detected_when_menu_bar_clock_ticks_between_frames(self):
        lines = [click("05:41:30", "^Set Up Later$")]
        lines += [obs("05:41:44", t) for t in self.SIRI_LIVE + ["ABC \u2022 Sun 13 Dec 20:41"]]
        lines += [obs("05:42:04", t) for t in self.SIRI_LIVE + ["ABC \u2022 Sun 13 Dec 20:42"]]
        for i in range(5):
            lines += noise(f"05:5{i}:35")
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "setup-screen-drift", ev)
        self.assertEqual(ev["last_screen_repeats"], 2, ev)

    def test_one_ocr_noise_token_still_same_screen(self):
        lines = [click("05:41:30", "^Set Up Later$")]
        lines += [obs("05:41:44", t) for t in self.SIRI_LIVE]
        lines += [obs("05:42:04", t) for t in self.SIRI_LIVE + ["<"]]
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "setup-screen-drift", ev)

    def test_stuck_before_any_click_stays_retryable(self):
        # Live 27.2/27.3 logs: the keyboard-driven Language step sometimes types before the pane is ready and
        # the screen sits there with zero clicks logged; a later attempt succeeded, so it must stay a retry.
        lang = ["Language", "English (UK)", "English", "English (Australia)", "English (Canada)"]
        lines = [obs(f"02:4{i}:10", t) for i in range(4) for t in lang]
        for i in range(5):
            lines += noise(f"02:5{i}:35")
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "vnc-stall", ev)
        self.assertIsNone(ev["last_click"], ev)

    def _probe(self, lines, stuck_seconds, now):
        tmp = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False, encoding="utf-8")
        tmp.write("\n".join(lines) + "\n"); tmp.close()
        try:
            env = dict(os.environ, APPLEWORM_STALL_PROBE_NOW=str(now))
            proc = subprocess.run([sys.executable, SCRIPT, "--stuck-seconds", str(stuck_seconds), tmp.name],
                                  capture_output=True, text=True, env=env)
        finally:
            os.unlink(tmp.name)
        return proc.returncode, json.loads(proc.stdout.strip().splitlines()[-1])

    def _stuck_siri_lines(self):
        # Live 25F71 attempt 2: the stuck Siri screen re-observed every minute (clock tick), so the
        # noise-only guard never fires; only the probe can end it.
        lines = [click("06:14:20", "^Set Up Later$")]
        for minute in range(14, 25):
            lines += [obs(f"06:{minute:02d}:04", t) for t in self.SIRI_LIVE + [f"ABC \u2022 Sun 13 Dec 21:{minute:02d}"]]
        return lines

    def test_probe_fires_once_screen_stuck_for_window(self):
        first = datetime.datetime(2026, 12, 14, 6, 14, 4).timestamp()
        rc, ev = self._probe(self._stuck_siri_lines(), 900, first + 901)
        self.assertEqual(rc, 0, ev)
        self.assertAlmostEqual(ev["stuck_since_unix"], first, delta=1)

    def _stuck_language_lines(self):
        # Live 26C5047e: the keyboard-driven Language step never matched, so no click ever succeeded;
        # the static Language screen was re-OCR'd every few minutes for over an hour and the build held
        # the only VM slot until its deadline. Only the probe can end it.
        texts = ["Language", "English (UK)", "English", "English (Australia)", "Espa\u00f1ol"]
        lines = []
        for k in range(0, 45, 3):
            h, m = 11 + (58 + k) // 60, (58 + k) % 60
            lines += [obs(f"{h:02d}:{m:02d}:00", t) for t in texts]
        return lines

    def test_probe_fires_on_pre_click_stall_but_keeps_retry_kind(self):
        first = datetime.datetime(2026, 12, 14, 11, 58, 0).timestamp()
        rc, ev = self._probe(self._stuck_language_lines(), 900, first + 901)
        self.assertEqual(rc, 0, ev)
        self.assertEqual(ev["kind"], "vnc-stall", ev)
        self.assertEqual(ev.get("stuck_reason"), "pre-click-stall", ev)

    def test_probe_pre_click_quiet_before_window(self):
        first = datetime.datetime(2026, 12, 14, 11, 58, 0).timestamp()
        rc, ev = self._probe(self._stuck_language_lines(), 900, first + 600)
        self.assertEqual(rc, 1, ev)

    def test_probe_pre_click_single_frame_is_not_stuck(self):
        lines = [obs("11:58:00", t) for t in ["Language", "English"]]
        rc, ev = self._probe(lines, 900, datetime.datetime(2026, 12, 14, 13, 0, 0).timestamp())
        self.assertEqual(rc, 1, ev)

    def test_probe_quiet_before_window(self):
        first = datetime.datetime(2026, 12, 14, 6, 14, 4).timestamp()
        rc, ev = self._probe(self._stuck_siri_lines(), 900, first + 600)
        self.assertEqual(rc, 1, ev)

    def test_probe_never_fires_on_desktop_phase(self):
        lines = [obs("06:00:00", "Finder"), click("06:01:00", "^Get Started$")]
        for minute in range(2, 30):
            lines += [obs(f"06:{minute:02d}:04", t) for t in ["Terminal", "Shell", "curl -fsSL http://x/bootstrap.sh"]]
        rc, ev = self._probe(lines, 900, datetime.datetime(2026, 12, 14, 7, 0, 0).timestamp())
        self.assertEqual(rc, 1, ev)

    def test_probe_unreadable_log_is_not_a_stall(self):
        env = dict(os.environ, APPLEWORM_STALL_PROBE_NOW="9999999999")
        proc = subprocess.run([sys.executable, SCRIPT, "--stuck-seconds", "1", "/nonexistent/packer.log"],
                              capture_output=True, text=True, env=env)
        self.assertEqual(proc.returncode, 1, proc.stdout)

    def test_two_different_screens_after_click_is_not_drift(self):
        lines = [click("05:40:00", "^Continue$")]
        lines += [obs("05:40:10", t) for t in ["Screen Time", "Set Up Later", "Continue", "Downtime and App Limits"]]
        lines += [obs("05:40:40", t) for t in self.SIRI_LIVE]
        ev = run_evidence(lines)
        self.assertEqual(ev["kind"], "vnc-stall", ev)
        self.assertEqual(ev["last_screen_repeats"], 1, ev)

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

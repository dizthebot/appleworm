#!/usr/bin/env python3
"""Check the browser admission classifier without launching Safari."""

import pathlib
import subprocess
import sys
import tempfile
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
RUN = ROOT / "runner" / "harnesses" / "webkit-real-victim" / "run.sh"
SCRIPT = RUN.read_text().split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]


class ClassificationTest(unittest.TestCase):
    def test_launcher_uses_launchservices(self):
        source = RUN.read_text()
        self.assertIn('/usr/bin/open -a Safari "$URL"', source)
        self.assertNotIn('/usr/bin/osascript', source)

    def classify(self, marks="", crash=""):
        with tempfile.TemporaryDirectory() as root:
            out = pathlib.Path(root)
            (out / "crashes").mkdir()
            if marks:
                (out / "marks.jsonl").write_text(marks)
            if crash:
                (out / "crashes" / "Safari.ips").write_text(crash)
            return subprocess.check_output(
                [sys.executable, "-c", SCRIPT, str(out), "run-1"], text=True
            )

    def test_missing_marker_blocks_false_negative_and_crash_claim(self):
        for crash in ("", '{"procName":"Safari"}'):
            verdict = self.classify(crash=crash)
            self.assertIn("HARNESS_MISS_NO_PAGE_EXECUTION", verdict)
            self.assertIn("TARGET_TRIGGER_SENT=0", verdict)

    def test_wrong_run_or_phase_does_not_admit(self):
        for fields in ('{"run":"old","phase":"positive-control-script-executed"}',
                       '{"run":"run-1","phase":"page-loaded"}'):
            mark = '{"path":"/mark","fields":' + fields + '}\n'
            self.assertIn("HARNESS_MISS", self.classify(marks=mark))

    def test_positive_control_admits_real_browser_result(self):
        mark = '{"path":"/mark","fields":{"run":"run-1","phase":"positive-control-script-executed"}}\n'
        self.assertIn("NO_CRASH_OR_SIDE_EFFECT_YET", self.classify(marks=mark))
        self.assertIn("CANDIDATE_DISTINCT_VICTIM", self.classify(marks=mark, crash='{"procName":"Safari"}'))


if __name__ == "__main__":
    unittest.main()

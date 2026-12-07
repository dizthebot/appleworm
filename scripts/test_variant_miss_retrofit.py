#!/usr/bin/env python3
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("variant-miss-retrofit.py")


class VariantMissRetrofitTests(unittest.TestCase):
    def test_dry_run_uses_configured_root(self):
        with tempfile.TemporaryDirectory() as raw_root:
            root = Path(raw_root)
            leads_dir = root / "work" / "variant-diff" / "leads"
            leads_dir.mkdir(parents=True)
            (leads_dir / "sample.json").write_text(json.dumps([{
                "id": "sample-lead",
                "tags": ["miss-retrospective"],
                "target_binary": "/not/in/default/watchlist",
            }]))
            env = os.environ.copy()
            env["APPLEWORM_ROOT"] = str(root)
            result = subprocess.run(
                [sys.executable, str(SCRIPT)],
                check=False,
                capture_output=True,
                text=True,
                env=env,
            )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("sample.json sample-lead -> missing-surface", result.stdout)
        summary = json.loads(result.stdout[result.stdout.index("{"):])
        self.assertEqual(summary["processed"], 1)
        self.assertEqual(summary["classes"], {"missing-surface": 1})


if __name__ == "__main__":
    unittest.main()

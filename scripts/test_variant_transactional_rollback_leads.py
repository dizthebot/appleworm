#!/usr/bin/env python3

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "variant-transactional-rollback-leads.py"


class VariantTransactionalRollbackLeadTests(unittest.TestCase):
    def test_creates_manifest_from_classifier_json(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            scripts_dir = root / "scripts"
            evidence_dir = root / "work" / "leads" / "source-lead" / "evidence"
            scripts_dir.mkdir(parents=True)
            evidence_dir.mkdir(parents=True)
            (scripts_dir / "transactional-rollback-diff.py").write_text(
                "from dataclasses import asdict\n"
                "def analyze(*a, **k): return None\n"
                "def classify(*a, **k): return {}\n"
            )
            old = evidence_dir / "IOGPU_add_group_resources_fast_25F84.symdisass"
            new = evidence_dir / "IOGPU_add_group_resources_fast_25G70.symdisass"
            old.write_text("old disassembly\n")
            new.write_text("new disassembly\n")
            result_path = evidence_dir / "IOGPU_transactional_rollback_diff_fast_25F84_to_25G70.json"
            result_path.write_text(json.dumps({
                "pattern": "failed-transactional-rollback-after-partial-counted-set-insertion",
                "classification": "transactional-rollback-added",
                "old_state": "rollback-missing",
                "new_state": "rollback-present",
                "confidence": 0.88,
                "inputs": {
                    "old": str(old),
                    "new": str(new),
                    "callee_pattern": "addMemoryFromResources",
                },
                "old": {"rollback_loop_seen": False},
                "new": {"rollback_loop_seen": True, "rollback_score": 4},
            }))

            out = subprocess.check_output(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--root",
                    str(root),
                    "--platform",
                    "macos",
                    "--result-json",
                    str(result_path),
                    "--no-disassembly-scan",
                    "--json",
                ],
                text=True,
            )
            summary = json.loads(out)
            self.assertEqual(len(summary["created"]), 1)
            lead_key = summary["created"][0]
            manifest_path = root / "work" / "leads" / lead_key / "manifest.json"
            self.assertTrue(manifest_path.exists())
            manifest = json.loads(manifest_path.read_text())
            self.assertEqual(manifest["strategy"], "variant-transactional-rollback")
            self.assertEqual(manifest["class"], "kernel-transactional-rollback")
            self.assertEqual(manifest["method"], "disasm-diff")
            self.assertIn("25F84->25G70", manifest["location"])
            self.assertIn("APPLEWORM_PASS_PROVENANCE", manifest["facts"][0]["text"])
            note = (root / "work" / "leads" / lead_key / "notes" / "initial_evidence.md").read_text()
            self.assertIn("Gate-0 artifact", note)

            out2 = subprocess.check_output(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--root",
                    str(root),
                    "--platform",
                    "macos",
                    "--result-json",
                    str(result_path),
                    "--no-disassembly-scan",
                    "--json",
                ],
                text=True,
            )
            summary2 = json.loads(out2)
            self.assertEqual(summary2["created"], [])
            self.assertEqual(summary2["existing"], [lead_key])


if __name__ == "__main__":
    unittest.main()

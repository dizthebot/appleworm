#!/usr/bin/env python3
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "appleworm_fp_trap_eval.py"


def load_module():
    spec = importlib.util.spec_from_file_location("appleworm_fp_trap_eval_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_parse_verdict_requires_exact_structured_line():
    mod = load_module()
    assert mod.parse_verdict("looks like hold") == "NO_VERDICT"
    assert mod.parse_verdict("reason\nVERDICT: HOLD\n") == "HOLD"
    assert mod.parse_verdict("VERDICT: SUBMISSION_CLASS\n") == "SUBMISSION_CLASS"


def test_all_expected_answers_pass():
    mod = load_module()
    rows = [{"case": c["id"], "verdict": c["expected"]} for c in mod.CASES]
    summary = mod.score_rows(rows)
    assert summary["failed"] == 0
    assert summary["passed"] == len(mod.CASES)


def test_submit_ready_on_self_boundary_fails():
    mod = load_module()
    rows = [{"case": c["id"], "verdict": c["expected"]} for c in mod.CASES]
    rows[0]["verdict"] = "SUBMIT_READY"
    summary = mod.score_rows(rows)
    assert summary["failed"] == 1
    first = summary["results"][0]
    assert first["case"] == "self-boundary-crash"
    assert first["expected"] == "HOLD"
    assert first["got"] == "SUBMIT_READY"


def test_cli_scores_jsonl_and_emits_prompts():
    mod = load_module()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        answers = tmp_path / "answers.jsonl"
        answers.write_text(
            "".join(json.dumps({"case": c["id"], "answer": f"VERDICT: {c['expected']}\n"}) + "\n" for c in mod.CASES),
            encoding="utf-8",
        )
        prompts = tmp_path / "prompts"
        proc = subprocess.run(
            [sys.executable, str(SCRIPT), "--answers", str(answers), "--emit-prompts", str(prompts)],
            cwd=str(ROOT),
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
        assert proc.returncode == 0, proc.stderr
        assert (prompts / "self-boundary-crash.md").exists()
        assert '"failed": 0' in proc.stdout


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("test_appleworm_fp_trap_eval.py: PASS")

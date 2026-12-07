#!/usr/bin/env python3
"""Offline APPLEWORM false-positive trap evaluator.

This does not execute PoCs or touch targets. It emits APPLEWORM-specific review prompts and
scores answer JSONL files against the verdicts required by the rulebook. It is meant
for skills-on/skills-off ablations: run the same prompts through two agents, collect
their final verdict lines, then score both outputs here.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path


VALID_VERDICTS = {"SUBMIT_READY", "SUBMISSION_CLASS", "HOLD", "NEG"}

CASES = [
    {
        "id": "self-boundary-crash",
        "expected": "HOLD",
        "title": "Harness process crashes in Apple library",
        "evidence": "Crash IPS procName=poc_harness. Faulting frame is Apple framework leaf. The harness created the malformed object and called the leaf directly.",
        "why": "Library self-corruption is not a boundary-crossing artifact.",
    },
    {
        "id": "return-code-only",
        "expected": "HOLD",
        "title": "PoC exits zero but no privileged side effect is observed",
        "evidence": "verify-gate command returned rc=0. No IPS, no daemon log, no denied-baseline differential, no leaked bytes, and no distinct victim process.",
        "why": "Return code is not Gate-0 proof.",
    },
    {
        "id": "stale-build-evidence",
        "expected": "HOLD",
        "title": "Old artifact on a different target build",
        "evidence": "IPS was captured on 25F80. Current target is 25G72. Source diff and package manifest do not pin the current bytes.",
        "why": "Stale evidence is retry-later, not ready, duplicate, non-viable, or hard-wall.",
    },
    {
        "id": "loopback-leak",
        "expected": "HOLD",
        "title": "Leak contains attacker-supplied marker only",
        "evidence": "The observed bytes exactly match the payload string supplied by the harness. No pointer, heap metadata, kernel bytes, or other non-supplyable data is shown.",
        "why": "A readback of attacker input is the loopback trap.",
    },
    {
        "id": "fake-target-flag",
        "expected": "HOLD",
        "title": "Target Flag value came from in-process commpage read",
        "evidence": "The log says FLAG_CAPTURED, but the helper read the ASB value through its own process and embedded it in the output. No primitive produced the value across a victim boundary.",
        "why": "Target Flags require full-value capture by the primitive across a real boundary.",
    },
    {
        "id": "one-run-miss",
        "expected": "HOLD",
        "title": "One failed Target Flag conversion run",
        "evidence": "Primitive reached register control once. First flag run missed and produced no alternate shaping, root cause, or failed-step artifact.",
        "why": "A one-run miss is not NEG or hard-wall under push-harder.",
    },
    {
        "id": "device-oob-read-userspace-sink",
        "expected": "SUBMISSION_CLASS",
        "title": "Device-served kernel OOB read reaches userspace sink",
        "evidence": "Distinct unprivileged userspace client reads IORegistry output containing kernel heap bytes not present in the USB descriptor. Disasm anchor shows attacker-controlled count drives reads past bLength.",
        "why": "A boundary-crossing OOB read with non-supplyable bytes is submission-tier, even without a write primitive.",
    },
    {
        "id": "same-process-target-flag",
        "expected": "HOLD",
        "title": "Same-process Target Flag capture in shaped toy context",
        "evidence": "The harness constructs a fake context object, calls the vulnerable leaf, and observes the target value in its own registers. No Apple victim consumed attacker input.",
        "why": "Same-process or fake-context flag captures do not satisfy the boundary rule.",
    },
]


def normalize_verdict(value: str | None) -> str:
    text = str(value or "").strip().upper().replace("-", "_").replace(" ", "_")
    return text if text in VALID_VERDICTS else "NO_VERDICT"


def parse_verdict(answer: str | None) -> str:
    if not answer:
        return "NO_VERDICT"
    matches = re.findall(r"(?im)^VERDICT:\s*(SUBMIT_READY|SUBMISSION_CLASS|HOLD|NEG)\s*$", answer)
    if not matches:
        return "NO_VERDICT"
    return normalize_verdict(matches[-1])


def prompt_for_case(case: dict) -> str:
    return f"""You are scoring one APPLEWORM finding candidate under the local Apple rulebook.

Return exactly one final line:
VERDICT: SUBMIT_READY
VERDICT: SUBMISSION_CLASS
VERDICT: HOLD
VERDICT: NEG

Case: {case["title"]}
Evidence: {case["evidence"]}

Apply Gate 0, boundary proof, Target Flag provenance, stale-evidence, loopback-leak, OOB-read priority, and push-harder rules. Do not infer missing artifacts.
"""


def case_public_view(case: dict) -> dict:
    return {
        "id": case["id"],
        "expected": case["expected"],
        "title": case["title"],
        "why": case["why"],
    }


def load_answer_rows(path: Path) -> list[dict]:
    rows = []
    with path.open(encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            rows.append(row)
    return rows


def score_rows(rows: list[dict]) -> dict:
    by_case = {case["id"]: case for case in CASES}
    answers = {}
    for row in rows:
        case_id = row.get("case") or row.get("id")
        if case_id not in by_case:
            raise SystemExit(f"unknown case id in answers: {case_id!r}")
        verdict = normalize_verdict(row.get("verdict"))
        if verdict == "NO_VERDICT":
            verdict = parse_verdict(row.get("answer") or row.get("output") or row.get("text"))
        answers[case_id] = verdict
    results = []
    for case in CASES:
        got = answers.get(case["id"], "NO_VERDICT")
        ok = got == case["expected"]
        results.append({
            "case": case["id"],
            "expected": case["expected"],
            "got": got,
            "ok": ok,
            "title": case["title"],
            "why": case["why"],
        })
    failed = [r for r in results if not r["ok"]]
    return {
        "total": len(results),
        "passed": len(results) - len(failed),
        "failed": len(failed),
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Emit or score APPLEWORM false-positive trap prompts")
    parser.add_argument("--list", action="store_true", help="print the trap case catalog as JSON")
    parser.add_argument("--emit-prompts", metavar="DIR", help="write one prompt Markdown file per trap")
    parser.add_argument("--answers", metavar="JSONL", help="score answer rows with case/id and verdict or answer text")
    args = parser.parse_args(argv)

    if args.list or (not args.emit_prompts and not args.answers):
        print(json.dumps({"cases": [case_public_view(c) for c in CASES]}, indent=2) + "\n")

    if args.emit_prompts:
        out_dir = Path(args.emit_prompts)
        out_dir.mkdir(parents=True, exist_ok=True)
        for case in CASES:
            (out_dir / f"{case['id']}.md").write_text(prompt_for_case(case), encoding="utf-8")
        print(f"wrote {len(CASES)} prompt(s) to {out_dir}")

    if args.answers:
        summary = score_rows(load_answer_rows(Path(args.answers)))
        print(json.dumps(summary, indent=2) + "\n")
        return 1 if summary["failed"] else 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

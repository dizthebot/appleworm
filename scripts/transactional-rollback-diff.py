#!/usr/bin/env python3
"""
Detect transactional rollback fixes in old/new symbolized disassembly.

This is a static lead classifier, not proof. It looks for the patch shape where
a caller invokes a mutating helper, checks a non-zero failure return, then runs a
bounded rollback loop over previously supplied elements before returning.

Usage:
  scripts/transactional-rollback-diff.py --old old.symdisass --new new.symdisass \
      --callee-pattern addMemoryFromResources --json
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable


CALL_MNEMONICS = {"bl", "blr", "blraa", "blrab", "braa", "brab"}
CONDITIONAL_BRANCH_PREFIXES = ("b.", "cbz", "cbnz", "tbz", "tbnz")
FUNCTION_HEADER_RE = re.compile(r"^[A-Za-z_~].*\):$")


@dataclass
class Instruction:
    line_no: int
    address: int | None
    text_address: str
    mnemonic: str
    operands: str
    raw: str


@dataclass
class RollbackFeatures:
    callee_call_seen: bool = False
    failure_return_checked: bool = False
    rollback_loop_seen: bool = False
    loop_start_address: str = ""
    loop_branch_address: str = ""
    input_array_iteration: bool = False
    state_decrement: bool = False
    slot_or_bitmap_clear: bool = False
    release_or_remove_call: bool = False
    rollback_score: int = 0
    rollback_window: list[str] | None = None


def parse_instruction(line_no: int, line: str) -> Instruction | None:
    stripped = line.strip()
    if not stripped or stripped.endswith(":") and not stripped.startswith("0x"):
        return None
    if stripped.startswith(";"):
        return None
    m = re.match(r"^(0x[0-9a-fA-F]+):\s*(?:[0-9a-fA-F]{2}\s+){0,8}\s*(.*)$", stripped)
    if not m:
        return None
    text_address, tail = m.groups()
    tail = tail.strip()
    if not tail:
        return None
    fields = tail.split(None, 1)
    mnemonic = fields[0].rstrip(",;").lower()
    operands = fields[1].strip() if len(fields) > 1 else ""
    try:
        address = int(text_address, 16)
    except ValueError:
        address = None
    return Instruction(line_no, address, text_address.lower(), mnemonic, operands, stripped)


def parse_disassembly(text: str) -> list[Instruction]:
    return [insn for i, line in enumerate(text.splitlines()) if (insn := parse_instruction(i, line))]


def call_matches(insn: Instruction, callee_re: re.Pattern[str] | None) -> bool:
    if insn.mnemonic not in CALL_MNEMONICS:
        return False
    if callee_re is None:
        return True
    return bool(callee_re.search(insn.operands))


def is_conditional_branch(insn: Instruction) -> bool:
    return insn.mnemonic.startswith(CONDITIONAL_BRANCH_PREFIXES)


def branch_target_address(insn: Instruction) -> int | None:
    text = insn.operands
    for pattern in (r"\bloc_([0-9a-fA-F]{8,})\b", r"\b(0x[0-9a-fA-F]+)\b"):
        m = re.search(pattern, text)
        if not m:
            continue
        token = m.group(1)
        if not token.startswith("0x"):
            token = "0x" + token
        try:
            return int(token, 16)
        except ValueError:
            continue
    return None


def instruction_text(insn: Instruction) -> str:
    return " ".join([insn.mnemonic, insn.operands]).strip().lower()


def has_scaled_pointer_iteration(window: Iterable[Instruction]) -> bool:
    for insn in window:
        text = instruction_text(insn)
        if "lsl #0x3" in text or "lsl #3" in text:
            if insn.mnemonic in {"add", "ldr", "ldur", "lsl"} or text.startswith("ldr "):
                return True
    return False


def has_state_decrement(window: Iterable[Instruction]) -> bool:
    saw_decrement = False
    for insn in window:
        text = instruction_text(insn)
        if insn.mnemonic in {"sub", "subs"} and re.search(r"#0x?1\b|#1\b", text):
            saw_decrement = True
            continue
        if saw_decrement and insn.mnemonic == "str":
            return True
    return False


def has_slot_or_bitmap_clear(window: Iterable[Instruction]) -> bool:
    for insn in window:
        text = instruction_text(insn)
        if insn.mnemonic == "str" and ("xzr" in text or "wzr" in text):
            return True
        if insn.mnemonic == "bic":
            return True
    return False


def has_release_or_remove_call(window: Iterable[Instruction]) -> bool:
    for insn in window:
        text = instruction_text(insn)
        if insn.mnemonic == "blraa":
            return True
        if insn.mnemonic in CALL_MNEMONICS and any(token in text for token in ("release", "remove", "free", "detach", "cleanup", "rollback")):
            return True
    return False


def function_blocks(text: str) -> list[str]:
    blocks: list[list[str]] = []
    current: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if FUNCTION_HEADER_RE.match(stripped) and current:
            blocks.append(current)
            current = [line]
            continue
        current.append(line)
    if current:
        blocks.append(current)
    return ["\n".join(block) for block in blocks]


def analyze(text: str, callee_pattern: str | None = None) -> RollbackFeatures:
    best = RollbackFeatures(rollback_window=[])
    for block in function_blocks(text):
        features = analyze_block(block, callee_pattern)
        if not features.callee_call_seen:
            continue
        if features.rollback_score > best.rollback_score or (features.callee_call_seen and not best.callee_call_seen):
            best = features
    return best


def analyze_block(text: str, callee_pattern: str | None = None) -> RollbackFeatures:
    insns = parse_disassembly(text)
    callee_re = re.compile(callee_pattern, re.IGNORECASE) if callee_pattern else None
    features = RollbackFeatures(rollback_window=[])
    call_index = -1
    for idx, insn in enumerate(insns):
        if call_matches(insn, callee_re):
            call_index = idx
            features.callee_call_seen = True
            break
    if call_index < 0:
        return features

    post_call = insns[call_index + 1 :]
    for insn in post_call[:12]:
        if is_conditional_branch(insn):
            features.failure_return_checked = True
            break

    addr_to_index = {insn.address: idx for idx, insn in enumerate(insns) if insn.address is not None}
    for branch_idx, insn in enumerate(post_call, start=call_index + 1):
        if not is_conditional_branch(insn):
            continue
        target = branch_target_address(insn)
        if target is None or insn.address is None or target >= insn.address:
            continue
        start_idx = addr_to_index.get(target)
        if start_idx is None or start_idx <= call_index:
            continue
        window = insns[start_idx : branch_idx + 1]
        if len(window) < 6:
            continue
        input_array_iteration = has_scaled_pointer_iteration(window)
        state_decrement = has_state_decrement(window)
        slot_or_bitmap_clear = has_slot_or_bitmap_clear(window)
        release_or_remove_call = has_release_or_remove_call(window)
        score = sum([input_array_iteration, state_decrement, slot_or_bitmap_clear, release_or_remove_call])
        if score < 3:
            continue
        features.rollback_loop_seen = True
        features.loop_start_address = insns[start_idx].text_address
        features.loop_branch_address = insn.text_address
        features.input_array_iteration = input_array_iteration
        features.state_decrement = state_decrement
        features.slot_or_bitmap_clear = slot_or_bitmap_clear
        features.release_or_remove_call = release_or_remove_call
        features.rollback_score = score
        features.rollback_window = [w.raw for w in window[:80]]
        break
    return features


def classify(old: RollbackFeatures, new: RollbackFeatures) -> dict:
    pattern = "failed-transactional-rollback-after-partial-counted-set-insertion"
    if new.rollback_loop_seen and not old.rollback_loop_seen:
        classification = "transactional-rollback-added"
        old_state = "rollback-missing"
        new_state = "rollback-present"
        confidence = 0.88 if old.failure_return_checked and new.failure_return_checked else 0.80
    elif new.rollback_loop_seen and old.rollback_loop_seen:
        classification = "rollback-present-both"
        old_state = "rollback-present"
        new_state = "rollback-present"
        confidence = 0.50
    elif old.rollback_loop_seen and not new.rollback_loop_seen:
        classification = "rollback-removed"
        old_state = "rollback-present"
        new_state = "rollback-missing"
        confidence = 0.70
    else:
        classification = "no-transactional-rollback-signal"
        old_state = "rollback-missing"
        new_state = "rollback-missing"
        confidence = 0.20
    return {
        "pattern": pattern,
        "classification": classification,
        "old_state": old_state,
        "new_state": new_state,
        "confidence": confidence,
        "lead_tags": [
            "kernel",
            "iokit",
            "transactional-rollback",
            "partial-insertion",
            "state-consistency",
        ],
        "appleworm_next": "Map caller reach, force the failing callee condition in verify-vm, and require a Gate-0 kernel artifact before submission.",
    }


def render_text(result: dict) -> str:
    old = result["old"]
    new = result["new"]
    lines = [
        f"classification={result['classification']}",
        f"pattern={result['pattern']}",
        f"confidence={result['confidence']}",
        f"old_state={result['old_state']} new_state={result['new_state']}",
        f"old_features={old}",
        f"new_features={new}",
        "tags=" + ",".join(result["lead_tags"]),
        "next=" + result["appleworm_next"],
    ]
    return "\n".join(lines)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", required=True, help="old/N-1 symbolized disassembly file")
    parser.add_argument("--new", required=True, help="new/N symbolized disassembly file")
    parser.add_argument("--callee-pattern", default=None, help="regex matching the mutating helper call to anchor on")
    parser.add_argument("--json", action="store_true", help="emit structured JSON")
    args = parser.parse_args(argv)

    old_path = Path(args.old)
    new_path = Path(args.new)
    if not old_path.is_file():
        print(f"transactional-rollback-diff: old disassembly not found: {old_path}", file=sys.stderr)
        return 2
    if not new_path.is_file():
        print(f"transactional-rollback-diff: new disassembly not found: {new_path}", file=sys.stderr)
        return 2

    old_features = analyze(old_path.read_text(errors="replace"), args.callee_pattern)
    new_features = analyze(new_path.read_text(errors="replace"), args.callee_pattern)
    result = classify(old_features, new_features)
    result["old"] = asdict(old_features)
    result["new"] = asdict(new_features)
    result["inputs"] = {
        "old": str(old_path),
        "new": str(new_path),
        "callee_pattern": args.callee_pattern or "",
    }

    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))

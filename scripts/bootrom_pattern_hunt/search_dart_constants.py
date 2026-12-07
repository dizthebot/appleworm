#!/usr/bin/env python3
"""
search_dart_constants.py

Replay SecureROM-derived DART/MMIO constants against mutable firmware blobs.

This is a static triage helper, not proof. It searches raw ARM64 code/data for:
  - exact strings and qword constants;
  - ARM64 wide-immediate materialization (mov/movz/movn + movk); and
  - nearby memory/call/control-flow signals to rank manual review windows.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

try:
    from capstone import Cs, CsInsn, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_REG
except ImportError as exc:
    raise SystemExit("capstone is required: pip install capstone") from exc


DEFAULT_TARGETS = {
    "a12_usb_dart_mmio": 0x239900000,
    "a12_sio_dart_mmio": 0x235004000,
}

STRING_PATTERNS = {
    "ascii_usb_dart": b"USB DART",
    "ascii_sio_dart": b"SIO DART",
}

LOAD_OPS = {"ldrb", "ldrh", "ldr", "ldrsw", "ldur", "ldurh", "ldurb"}
STORE_OPS = {"strb", "strh", "str", "stur", "sturh", "sturb", "stp"}
CALL_OPS = {"bl", "blr"}
BRANCH_OPS = {"b", "br", "cbz", "cbnz", "tbz", "tbnz"}
BARRIER_OPS = {"dmb", "dsb", "isb"}
CACHE_OPS = {"dc", "ic"}
WIDE_MOV_OPS = {"mov", "movz", "movn", "movk"}


@dataclass
class InstructionInfo:
    vaddr: str
    mnemonic: str
    op_str: str


@dataclass
class Hit:
    kind: str
    name: str
    offset: str
    vaddr: str
    confidence: str
    details: dict
    signals: dict[str, int] = field(default_factory=dict)
    instructions: list[InstructionInfo] = field(default_factory=list)


@dataclass
class FileReport:
    file: str
    sha256: str
    size: int
    hits: list[Hit]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_targets(values: list[str]) -> dict[str, int]:
    targets = dict(DEFAULT_TARGETS)
    for item in values:
        if "=" not in item:
            raise SystemExit(f"target must be name=value, got {item!r}")
        name, value = item.split("=", 1)
        targets[name] = int(value, 0)
    return targets


def disassemble(data: bytes, base: int) -> list[CsInsn]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    return list(md.disasm(data, base))


def disassemble_window(data: bytes, base: int, start: int, size: int) -> list[CsInsn]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    md.skipdata = True
    end = min(len(data), start + size)
    return list(md.disasm(data[start:end], base + start))


def reg_name(insn: CsInsn, idx: int) -> str | None:
    try:
        operands = insn.operands
    except Exception:
        return None
    if len(operands) <= idx or operands[idx].type != ARM64_OP_REG:
        return None
    return insn.reg_name(operands[idx].value.reg)


def imm_value(insn: CsInsn, idx: int) -> int | None:
    try:
        operands = insn.operands
    except Exception:
        return None
    if len(operands) <= idx or operands[idx].type != ARM64_OP_IMM:
        return None
    return operands[idx].value.imm


def operand_width(reg: str | None) -> int:
    if not reg:
        return 64
    return 32 if reg.startswith("w") else 64


def shift_from_op_str(insn: CsInsn) -> int:
    if "lsl #" not in insn.op_str:
        return 0
    try:
        return int(insn.op_str.rsplit("lsl #", 1)[1].split(",", 1)[0].strip(), 0)
    except ValueError:
        return 0


def apply_wide_mov(prior: int | None, insn: CsInsn) -> tuple[str, int] | None:
    dst = reg_name(insn, 0)
    imm = imm_value(insn, 1)
    if not dst or imm is None:
        return None
    width = operand_width(dst)
    mask = (1 << width) - 1
    shift = shift_from_op_str(insn)
    field_mask = (0xffff << shift) & mask
    mnemonic = insn.mnemonic

    if mnemonic in {"mov", "movz"}:
        value = (imm << shift) & mask
    elif mnemonic == "movn":
        value = (~(imm << shift)) & mask
    elif mnemonic == "movk":
        if prior is None:
            return None
        value = (prior & ~field_mask) | ((imm << shift) & field_mask)
    else:
        return None
    return dst, value


def summarize_window(window: list[CsInsn]) -> dict[str, int]:
    c = Counter()
    for insn in window:
        m = insn.mnemonic
        if m in LOAD_OPS:
            c["loads"] += 1
        if m in STORE_OPS:
            c["stores"] += 1
        if m in CALL_OPS:
            c["calls"] += 1
        if m in BRANCH_OPS or m.split(".")[0] in BRANCH_OPS:
            c["branches"] += 1
        if m in BARRIER_OPS:
            c["barriers"] += 1
        if m in CACHE_OPS:
            c["cache_ops"] += 1
    return dict(c)


def format_window(window: list[CsInsn]) -> list[InstructionInfo]:
    return [InstructionInfo(f"0x{insn.address:x}", insn.mnemonic, insn.op_str) for insn in window]


def window_around(instructions: list[CsInsn], idx: int, radius: int) -> list[CsInsn]:
    return instructions[max(0, idx - radius):min(len(instructions), idx + radius + 1)]


def scan_exact(data: bytes, base: int, targets: dict[str, int], max_hits_per_pattern: int) -> list[Hit]:
    hits: list[Hit] = []
    patterns = dict(STRING_PATTERNS)
    for name, value in targets.items():
        patterns[f"qword_{name}"] = value.to_bytes(8, "little")
        patterns[f"dword_low_{name}"] = (value & 0xffffffff).to_bytes(4, "little")

    for name, pat in patterns.items():
        start = 0
        count = 0
        while True:
            off = data.find(pat, start)
            if off < 0:
                break
            start = off + 1
            count += 1
            if count > max_hits_per_pattern:
                continue
            confidence = "medium" if name.startswith(("ascii_", "qword_")) else "low"
            hits.append(
                Hit(
                    kind="exact_bytes",
                    name=name,
                    offset=f"0x{off:x}",
                    vaddr=f"0x{base + off:x}",
                    confidence=confidence,
                    details={"pattern_hex": pat.hex()},
                )
            )
    return hits


def scan_wide_immediates(
    data: bytes,
    base: int,
    targets: dict[str, int],
    window_radius: int,
    max_hits_per_target: int,
) -> list[Hit]:
    hits: list[Hit] = []
    counts = Counter()

    target_by_value = {value: name for name, value in targets.items()}
    target_32_by_value = {value & 0xffffffff: name for name, value in targets.items()}
    interesting_chunks = {0, 0xffff}
    for value in targets.values():
        for shift in (0, 16, 32, 48):
            interesting_chunks.add((value >> shift) & 0xffff)

    seen: set[tuple[int, str]] = set()
    for off in range(0, len(data) - 4, 4):
        first = decode_wide_word(int.from_bytes(data[off:off + 4], "little"))
        if first is None:
            continue
        if first["imm16"] not in interesting_chunks:
            continue

        reg = first["reg"]
        value = apply_decoded_wide(None, first)
        if value is None:
            continue
        sequence = [(off, first, value)]

        for lookahead in range(1, 9):
            next_off = off + lookahead * 4
            if next_off + 4 > len(data):
                break
            decoded = decode_wide_word(int.from_bytes(data[next_off:next_off + 4], "little"))
            if decoded is None or decoded["reg"] != reg:
                continue
            next_value = apply_decoded_wide(value, decoded)
            if next_value is None:
                continue
            value = next_value
            sequence.append((next_off, decoded, value))

            matched_value = None
            matched_name = None
            if value in target_by_value:
                matched_value = value
                matched_name = target_by_value[value]
            elif decoded["width"] == 32 and value in target_32_by_value:
                matched_value = value
                matched_name = target_32_by_value[value] + "_low32"
            if matched_name is None:
                continue
            key = (next_off, matched_name)
            if key in seen or counts[matched_name] >= max_hits_per_target:
                continue
            seen.add(key)

            window_start = max(0, off - window_radius * 4)
            window = disassemble_window(data, base, window_start, (window_radius * 2 + lookahead + 1) * 4)
            signals = summarize_window(window)
            confidence = "high" if matched_value in target_by_value and (signals.get("stores") or signals.get("loads")) else "medium"
            if not (signals.get("stores") or signals.get("loads") or signals.get("calls")):
                confidence = "low"
            counts[matched_name] += 1
            hits.append(
                Hit(
                    kind="wide_immediate",
                    name=matched_name,
                    offset=f"0x{next_off:x}",
                    vaddr=f"0x{base + next_off:x}",
                    confidence=confidence,
                    details={
                        "register": reg,
                        "value": f"0x{matched_value:x}",
                        "wide_mov_sequence": [
                            {
                                "vaddr": f"0x{base + seq_off:x}",
                                "mnemonic": seq_decoded["mnemonic"],
                                "op_str": decoded_op_str(seq_decoded),
                                "partial_value": f"0x{seq_value:x}",
                            }
                            for seq_off, seq_decoded, seq_value in sequence[-4:]
                        ],
                    },
                    signals=signals,
                    instructions=format_window(window),
                )
            )
    return hits


def decode_wide_word(word: int) -> dict | None:
    # ARM64 move-wide immediate: sf opc 100101 hw imm16 Rd.
    if (word & 0x1f800000) != 0x12800000:
        return None
    opc = (word >> 29) & 0x3
    if opc == 1:
        return None
    sf = (word >> 31) & 0x1
    hw = (word >> 21) & 0x3
    if not sf and hw >= 2:
        return None
    imm16 = (word >> 5) & 0xffff
    rd = word & 0x1f
    mnemonic = {0: "movn", 2: "movz", 3: "movk"}[opc]
    width = 64 if sf else 32
    return {
        "mnemonic": mnemonic,
        "reg": f"{'x' if sf else 'w'}{rd}",
        "rd": rd,
        "imm16": imm16,
        "shift": hw * 16,
        "width": width,
    }


def apply_decoded_wide(prior: int | None, decoded: dict) -> int | None:
    mask = (1 << decoded["width"]) - 1
    field_mask = (0xffff << decoded["shift"]) & mask
    imm = decoded["imm16"] << decoded["shift"]
    if decoded["mnemonic"] == "movz":
        return imm & mask
    if decoded["mnemonic"] == "movn":
        return (~imm) & mask
    if decoded["mnemonic"] == "movk":
        if prior is None:
            return None
        return (prior & ~field_mask) | (imm & field_mask)
    return None


def decoded_op_str(decoded: dict) -> str:
    suffix = f", lsl #{decoded['shift']}" if decoded["shift"] else ""
    return f"{decoded['reg']}, #0x{decoded['imm16']:x}{suffix}"


def iter_files(patterns: list[str]) -> Iterable[Path]:
    seen: set[Path] = set()
    for pattern in patterns:
        for path in sorted(Path().glob(pattern)):
            if path.is_file() and path not in seen:
                seen.add(path)
                yield path


def scan_file(path: Path, args: argparse.Namespace, targets: dict[str, int]) -> FileReport:
    data = path.read_bytes()
    hits = scan_exact(data, args.base, targets, args.max_exact_hits_per_pattern)
    hits.extend(scan_wide_immediates(data, args.base, targets, args.window_radius, args.max_wide_hits_per_target))
    return FileReport(file=str(path), sha256=sha256_bytes(data), size=len(data), hits=hits)


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay DART/MMIO constants against raw firmware blobs.")
    parser.add_argument("bins", nargs="+", help="Glob(s) for raw binaries")
    parser.add_argument("--base", type=lambda value: int(value, 0), default=0x100000000)
    parser.add_argument("--target", action="append", default=[], help="Extra target as name=value")
    parser.add_argument("--max-exact-hits-per-pattern", type=int, default=16)
    parser.add_argument("--max-wide-hits-per-target", type=int, default=16)
    parser.add_argument("--window-radius", type=int, default=10)
    parser.add_argument("--out", type=Path, default=Path("work/bootrom_pattern_hunt/reports/dart_constant_matches.json"))
    args = parser.parse_args()

    targets = parse_targets(args.target)
    reports = [scan_file(path, args, targets) for path in iter_files(args.bins)]
    matched = [report for report in reports if report.hits]
    out = {
        "base": f"0x{args.base:x}",
        "targets": {name: f"0x{value:x}" for name, value in targets.items()},
        "total_files": len(reports),
        "matched_files": len(matched),
        "total_hits": sum(len(report.hits) for report in matched),
        "files": [asdict(report) for report in matched],
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
    print(f"[*] scanned {len(reports)} file(s)")
    print(f"[*] matched {len(matched)} file(s), total hits {out['total_hits']}")
    print(f"[*] wrote {args.out}")
    for report in matched[:40]:
        counts = Counter(hit.name for hit in report.hits)
        print(f"    {report.file}: {dict(counts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

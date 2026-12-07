#!/usr/bin/env python3
from __future__ import annotations

"""
extract_ring_patterns.py

Scan a raw ARM64 Apple SecureROM dump for ring-buffer cursor-desync idioms
derived from the usbliter8 bug class:

    - fixed ring reset (constant subtract / base reload)
    - variable cursor advance from a loaded/derived length
    - device-supplied length trusted as a loop bound
    - nearby store (write) vs load (read)

Output: JSON file with candidate sites for manual triage and for replay
against mutable Apple binaries via search_macos_patterns.py.
"""

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterator

try:
    from capstone import Cs, CsInsn, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
except ImportError as exc:
    raise SystemExit("capstone is required: pip install capstone") from exc


@dataclass
class PatternSite:
    vaddr: int
    soc: str
    pattern_type: str
    confidence: str  # low / medium / high
    description: str
    instructions: list[dict] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


# Opcodes we care about for ring-buffer / cursor arithmetic.
ADD_OPS = {"add", "adds"}
SUB_OPS = {"sub", "subs"}
LOAD_OPS = {"ldrb", "ldrh", "ldr", "ldrsw", "ldursb", "ldursh", "ldursw", "ldur"}
STORE_OPS = {"strb", "strh", "str"}
LENGTH_REGS = {"w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
               "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"}


def load_binary(path: Path) -> bytes:
    data = path.read_bytes()
    if len(data) < 1024:
        raise SystemExit(f"dump too small: {len(data)} bytes")
    return data


def disassemble(data: bytes, base: int) -> Iterator[CsInsn]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    # Yield instruction by instruction; caller decides windowing.
    for insn in md.disasm(data, base):
        yield insn


def is_fixed_subtract(insn: CsInsn) -> bool:
    """True if insn subtracts an immediate constant from a register."""
    return insn.mnemonic in SUB_OPS and "#" in insn.op_str and "," in insn.op_str


def is_variable_add(insn: CsInsn) -> bool:
    """True if insn adds a register-derived value (not just immediate)."""
    if insn.mnemonic not in ADD_OPS:
        return False
    # Immediate adds are uninteresting for desync; we want add reg, reg, reg/ext.
    return "#" not in insn.op_str and len(insn.operands) >= 3


def is_load(insn: CsInsn) -> bool:
    return insn.mnemonic in LOAD_OPS


def is_store(insn: CsInsn) -> bool:
    return insn.mnemonic in STORE_OPS


def operands_contain(insn: CsInsn, reg_name: str) -> bool:
    for op in insn.operands:
        if op.type == 1:  # ARM64_OP_REG
            if insn.reg_name(op.value.reg) == reg_name:
                return True
        elif op.type == 3:  # ARM64_OP_MEM
            base = op.value.mem.base
            index = op.value.mem.index
            if base and insn.reg_name(base) == reg_name:
                return True
            if index and insn.reg_name(index) == reg_name:
                return True
    return False


def extract_immediate(insn: CsInsn) -> int | None:
    """Return the immediate value if the last operand is an immediate."""
    if not insn.operands:
        return None
    last = insn.operands[-1]
    if last.type == 2:  # ARM64_OP_IMM
        return last.value.imm
    return None


def scan_window(instructions: list[CsInsn], soc: str, window_size: int = 64) -> list[PatternSite]:
    """
    Scan a sliding window of instructions for combined idioms.
    Returns a list of PatternSite candidates.
    """
    sites: list[PatternSite] = []

    for i in range(len(instructions)):
        window = instructions[i:i + window_size]
        if len(window) < 4:
            continue

        # Look for a fixed subtract followed later by a variable add.
        fixed_subs = []
        var_adds = []
        loads = []
        stores = []

        for idx, insn in enumerate(window):
            if is_fixed_subtract(insn):
                imm = extract_immediate(insn)
                if imm and imm > 0:
                    fixed_subs.append((idx, insn, imm))
            elif is_variable_add(insn):
                var_adds.append((idx, insn))
            elif is_load(insn):
                loads.append((idx, insn))
            elif is_store(insn):
                stores.append((idx, insn))

        if not fixed_subs or not var_adds:
            continue

        # Strongest signal: fixed subtract and variable add touch the same
        # destination register (likely ring cursor).
        for sub_idx, sub_insn, sub_imm in fixed_subs:
            sub_dst = sub_insn.op_str.split(",")[0].strip()
            for add_idx, add_insn in var_adds:
                if add_idx <= sub_idx:
                    continue
                add_dst = add_insn.op_str.split(",")[0].strip()
                if add_dst == sub_dst:
                    # Check for a store/load using that register near the add.
                    mem_op_nearby = None
                    for st_idx, st_insn in stores:
                        if sub_idx < st_idx <= add_idx + 8 and operands_contain(st_insn, add_dst):
                            mem_op_nearby = st_insn
                            break
                    if not mem_op_nearby:
                        for ld_idx, ld_insn in loads:
                            if sub_idx < ld_idx <= add_idx + 8 and operands_contain(ld_insn, add_dst):
                                mem_op_nearby = ld_insn
                                break

                    if mem_op_nearby:
                        pattern_type = "ring_desync_write" if is_store(mem_op_nearby) else "ring_desync_read"
                        confidence = "high" if is_store(mem_op_nearby) else "medium"
                        desc = (
                            f"fixed subtract #{sub_imm} resets cursor {sub_dst}, "
                            f"then variable add advances it; {mem_op_nearby.mnemonic} "
                            f"uses the cursor within a few instructions."
                        )
                        sites.append(build_site(window, i, soc, pattern_type, confidence, desc))
                        break

        # Secondary signal: length register loaded from device field and used
        # as loop bound with no visible clamp.
        for ld_idx, ld_insn in loads:
            dst = ld_insn.op_str.split(",")[0].strip()
            if dst not in LENGTH_REGS:
                continue
            # Look for a later branch/compare using that register without a min/max clamp.
            used_as_bound = False
            for later in window[ld_idx + 1:ld_idx + 12]:
                if later.mnemonic in {"cmp", "cbz", "cbnz", "tbz", "tbnz", "csel", "cset"}:
                    if operands_contain(later, dst):
                        used_as_bound = True
                        break
                if later.mnemonic in SUB_OPS and operands_contain(later, dst):
                    used_as_bound = True
                    break
            if used_as_bound:
                # Avoid duplicating a site we already recorded.
                vaddr = window[0].address
                if not any(s.vaddr == vaddr for s in sites):
                    desc = (
                        f"loaded length {dst} from device field and used as bound "
                        f"without obvious clamp in the following instructions."
                    )
                    sites.append(build_site(window, i, soc, "length_trust_bound", "medium", desc))
                break

    # Deduplicate by start address + pattern type.
    seen: set[tuple[int, str]] = set()
    deduped = []
    for s in sites:
        key = (s.vaddr, s.pattern_type)
        if key not in seen:
            seen.add(key)
            deduped.append(s)
    return deduped


def build_site(window: list[CsInsn], start_idx: int, soc: str, pattern_type: str,
               confidence: str, description: str) -> PatternSite:
    vaddr = window[0].address
    instrs = [
        {
            "vaddr": f"0x{insn.address:x}",
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
            "bytes": insn.bytes.hex(),
        }
        for insn in window[:24]
    ]
    return PatternSite(
        vaddr=vaddr,
        soc=soc,
        pattern_type=pattern_type,
        confidence=confidence,
        description=description,
        instructions=instrs,
        notes=["requires manual caller-trace verification"],
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Extract ring-buffer patterns from an ARM64 BootROM dump.")
    parser.add_argument("dump", type=Path, help="Raw BootROM binary")
    parser.add_argument("--base", type=lambda x: int(x, 0), default=0x100000000,
                        help="Virtual base address of the dump (default: 0x100000000)")
    parser.add_argument("--soc", default="unknown", help="SoC identifier (e.g., t8020, t8030)")
    parser.add_argument("--window", type=int, default=64, help="Instruction window size")
    parser.add_argument("--out", type=Path, default=Path("patterns/ring_patterns.json"),
                        help="Output JSON path")
    args = parser.parse_args()

    data = load_binary(args.dump)
    print(f"[*] loaded {args.dump}: {len(data)} bytes @ base 0x{args.base:x}")

    instructions = list(disassemble(data, args.base))
    print(f"[*] disassembled {len(instructions)} instructions")

    sites = scan_window(instructions, args.soc, args.window)
    print(f"[*] found {len(sites)} candidate sites")

    args.out.parent.mkdir(parents=True, exist_ok=True)
    out_data = {
        "source": str(args.dump),
        "base": f"0x{args.base:x}",
        "soc": args.soc,
        "total_instructions": len(instructions),
        "sites": [asdict(s) for s in sites],
    }
    args.out.write_text(json.dumps(out_data, indent=2))
    print(f"[*] wrote {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

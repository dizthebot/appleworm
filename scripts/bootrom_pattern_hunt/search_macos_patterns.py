#!/usr/bin/env python3
from __future__ import annotations

"""
search_macos_patterns.py

Replay BootROM-derived ring-buffer/desync signatures against mutable Apple
binaries (kernelcache, DEXTs, frameworks, dylibs).

Supports:
    - Mach-O binaries (parsed with LIEF to extract __TEXT,__text)
    - Raw ARM64 code slices (--raw --base)

Output: JSON report of candidate matches with binary path, vaddr, and pattern
type, ready for manual triage.
"""

import argparse
import json
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

try:
    from capstone import Cs, CsInsn, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
except ImportError as exc:
    raise SystemExit("capstone is required: pip install capstone") from exc

try:
    import lief
    HAVE_LIEF = True
except ImportError:
    HAVE_LIEF = False


@dataclass
class BinaryMatch:
    binary: str
    vaddr: str
    pattern_type: str
    confidence: str
    description: str
    instructions: list[dict] = field(default_factory=list)


ADD_OPS = {"add", "adds"}
SUB_OPS = {"sub", "subs"}
LOAD_OPS = {"ldrb", "ldrh", "ldr", "ldrsw", "ldursb", "ldursh", "ldursw", "ldur"}
STORE_OPS = {"strb", "strh", "str"}
LENGTH_REGS = {"w0", "w1", "w2", "w3", "w4", "w5", "w6", "w7",
               "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"}
BOUND_OPS = {"cmp", "cmn", "cbz", "cbnz", "tbz", "tbnz", "csel", "cset", "sub", "subs"}
FIELD_LOAD_OPS = {"ldrb", "ldrh", "ldursb", "ldursh", "ldur", "ldr"}


def load_patterns(path: Path) -> list[dict]:
    data = json.loads(path.read_text())
    return data.get("sites", [])


def extract_macho_text(path: Path) -> tuple[bytes, int] | None:
    """Return (code_bytes, vmaddr) for the first executable ARM64/ARM64E section."""
    if not HAVE_LIEF:
        return None

    binaries: list[lief.MachO.Binary] = []
    try:
        parsed = lief.MachO.parse(str(path))
        if isinstance(parsed, lief.MachO.FatBinary):
            binaries = list(parsed)
        else:
            binaries = [parsed]
    except Exception as exc:
        print(f"[!] lief failed to parse {path}: {exc}", file=sys.stderr)
        return None

    ARM64_CPU_TYPE = 0x0100000c  # CPU_TYPE_ARM64 / CPU_TYPE_ARM64E
    for binary in binaries:
        if int(binary.header.cpu_type) != ARM64_CPU_TYPE:
            continue
        for sec in binary.sections:
            try:
                flags = int(sec.flags)
            except TypeError:
                flags = sec.flags.value if hasattr(sec.flags, "value") else 0
            if flags & 0x80000400:  # S_ATTR_PURE_INSTRUCTIONS / S_ATTR_SOME_INSTRUCTIONS
                if sec.size and sec.content:
                    return bytes(sec.content), sec.virtual_address
    return None


def disassemble(data: bytes, base: int) -> Iterable[CsInsn]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    yield from md.disasm(data, base)


def is_fixed_subtract(insn: CsInsn) -> bool:
    return insn.mnemonic in SUB_OPS and "#" in insn.op_str and "," in insn.op_str


def is_variable_add(insn: CsInsn) -> bool:
    if insn.mnemonic not in ADD_OPS:
        return False
    return "#" not in insn.op_str and len(insn.operands) >= 3


def is_load(insn: CsInsn) -> bool:
    return insn.mnemonic in LOAD_OPS


def is_store(insn: CsInsn) -> bool:
    return insn.mnemonic in STORE_OPS


def operands_contain(insn: CsInsn, reg_name: str) -> bool:
    for op in insn.operands:
        if op.type == 1:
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
    if not insn.operands:
        return None
    last = insn.operands[-1]
    if last.type == 2:
        return last.value.imm
    return None


def destination_reg(insn: CsInsn) -> str | None:
    if not insn.op_str or "," not in insn.op_str:
        return None
    return insn.op_str.split(",", 1)[0].strip()


def is_field_length_load(insn: CsInsn) -> bool:
    """True for small/value loads from memory into argument/result registers."""
    if insn.mnemonic not in FIELD_LOAD_OPS:
        return False
    dst = destination_reg(insn)
    if dst not in LENGTH_REGS:
        return False
    # Literal-pool loads are useful in ROM extraction, but too noisy in replay.
    return "[" in insn.op_str and "]" in insn.op_str


def is_bound_use(insn: CsInsn, reg_name: str) -> bool:
    return insn.mnemonic in BOUND_OPS and operands_contain(insn, reg_name)


def scan_binary(instructions: list[CsInsn], pattern_types: set[str],
                max_length_trust_matches: int) -> list[BinaryMatch]:
    matches: list[BinaryMatch] = []
    length_trust_matches = 0

    for i in range(len(instructions)):
        window = instructions[i:i + 64]
        if len(window) < 4:
            continue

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

        for sub_idx, sub_insn, sub_imm in fixed_subs:
            sub_dst = sub_insn.op_str.split(",")[0].strip()
            for add_idx, add_insn in var_adds:
                if add_idx <= sub_idx:
                    continue
                add_dst = add_insn.op_str.split(",")[0].strip()
                if add_dst != sub_dst:
                    continue

                mem_op = None
                mem_kind = None
                for st_idx, st_insn in stores:
                    if sub_idx < st_idx <= add_idx + 8 and operands_contain(st_insn, add_dst):
                        mem_op = st_insn
                        mem_kind = "write"
                        break
                if not mem_op:
                    for ld_idx, ld_insn in loads:
                        if sub_idx < ld_idx <= add_idx + 8 and operands_contain(ld_insn, add_dst):
                            mem_op = ld_insn
                            mem_kind = "read"
                            break

                if mem_op:
                    ptype = "ring_desync_write" if mem_kind == "write" else "ring_desync_read"
                    if ptype in pattern_types:
                        desc = (
                            f"fixed subtract #{sub_imm} resets cursor {sub_dst}, "
                            f"variable add advances it, then {mem_op.mnemonic} uses cursor."
                        )
                        instrs = [
                            {
                                "vaddr": f"0x{insn.address:x}",
                                "mnemonic": insn.mnemonic,
                                "op_str": insn.op_str,
                            }
                            for insn in window[:20]
                        ]
                        matches.append(BinaryMatch(
                            binary="",
                            vaddr=f"0x{window[0].address:x}",
                            pattern_type=ptype,
                            confidence="high" if mem_kind == "write" else "medium",
                            description=desc,
                            instructions=instrs,
                        ))
                    break

        if "length_trust_bound" in pattern_types and length_trust_matches < max_length_trust_matches:
            load_insn = window[0]
            if is_field_length_load(load_insn):
                dst = destination_reg(load_insn)
                bound_insn = None
                for later in window[1:13]:
                    if dst and is_bound_use(later, dst):
                        bound_insn = later
                        break
                if bound_insn:
                    desc = (
                        f"{load_insn.mnemonic} loads candidate length/control field into {dst}; "
                        f"{bound_insn.mnemonic} uses it as a bound/control value within 12 instructions."
                    )
                    instrs = [
                        {
                            "vaddr": f"0x{insn.address:x}",
                            "mnemonic": insn.mnemonic,
                            "op_str": insn.op_str,
                        }
                        for insn in window[:20]
                    ]
                    matches.append(BinaryMatch(
                        binary="",
                        vaddr=f"0x{load_insn.address:x}",
                        pattern_type="length_trust_bound",
                        confidence="low",
                        description=desc,
                        instructions=instrs,
                    ))
                    length_trust_matches += 1

    # Deduplicate by vaddr + pattern_type.
    seen: set[tuple[str, str]] = set()
    deduped = []
    for m in matches:
        key = (m.vaddr, m.pattern_type)
        if key not in seen:
            seen.add(key)
            deduped.append(m)
    return deduped


def process_binary(path: Path, pattern_types: set[str], raw_base: int | None,
                   max_length_trust_matches: int) -> list[BinaryMatch]:
    print(f"[*] scanning {path} ...")

    text = None
    base = None

    if raw_base is not None:
        text = path.read_bytes()
        base = raw_base
    else:
        result = extract_macho_text(path)
        if result:
            text, base = result
        else:
            # Fallback: treat whole file as raw ARM64 slice at base 0.
            text = path.read_bytes()
            base = 0

    if not text or len(text) < 16:
        print(f"[!] no code extracted from {path}", file=sys.stderr)
        return []

    instructions = list(disassemble(text, base))
    matches = scan_binary(instructions, pattern_types, max_length_trust_matches)
    for m in matches:
        m.binary = str(path)
    print(f"    {len(matches)} candidate matches")
    return matches


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay BootROM patterns against macOS binaries.")
    parser.add_argument("--patterns", type=Path, required=True, help="JSON pattern file from extract_ring_patterns.py")
    parser.add_argument("--bins", nargs="+", type=Path, required=True, help="Binaries to search")
    parser.add_argument("--raw", action="store_true", help="Treat inputs as raw code slices, not Mach-O")
    parser.add_argument("--base", type=lambda x: int(x, 0), default=None, help="Base vaddr for --raw inputs")
    parser.add_argument("--max-length-trust-matches-per-binary", type=int, default=3,
                        help="Cap weak length_trust_bound candidates per binary (default: 3)")
    parser.add_argument("--out", type=Path, default=Path("reports/macos_pattern_matches.json"))
    args = parser.parse_args()

    if args.raw and args.base is None:
        print("[--raw requires --base]", file=sys.stderr)
        return 1

    patterns = load_patterns(args.patterns)
    pattern_types = {p["pattern_type"] for p in patterns}
    print(f"[*] loaded {len(patterns)} patterns; types: {pattern_types}")

    all_matches: list[BinaryMatch] = []
    for bin_path in args.bins:
        if not bin_path.exists():
            print(f"[!] missing: {bin_path}", file=sys.stderr)
            continue
        all_matches.extend(process_binary(
            bin_path,
            pattern_types,
            args.base if args.raw else None,
            max(0, args.max_length_trust_matches_per_binary),
        ))

    args.out.parent.mkdir(parents=True, exist_ok=True)
    out_data = {
        "pattern_source": str(args.patterns),
        "total_matches": len(all_matches),
        "max_length_trust_matches_per_binary": max(0, args.max_length_trust_matches_per_binary),
        "matches": [asdict(m) for m in all_matches],
    }
    args.out.write_text(json.dumps(out_data, indent=2))
    print(f"[*] wrote {args.out} ({len(all_matches)} total matches)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

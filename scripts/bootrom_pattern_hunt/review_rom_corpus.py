#!/usr/bin/env python3
"""
review_rom_corpus.py

Static, string-anchored review helper for Apple SecureROM dumps.

This does not produce submission proof. It turns immutable/public ROM bytes into
pattern-oracle material by:

  - finding attack-surface strings (DFU/USB, DART/DMA, SEP, Image4/DER, panic);
  - recovering simple ARM64 xrefs to those strings; and
  - summarizing nearby instruction idioms for manual triage.

The output is a JSON report for APPLEWORM follow-up against mutable firmware or real
host/device boundaries.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable

try:
    from capstone import Cs, CsInsn, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN
    from capstone.arm64 import ARM64_OP_IMM, ARM64_OP_MEM, ARM64_OP_REG
except ImportError as exc:
    raise SystemExit("capstone is required: pip install capstone") from exc


CATEGORY_RULES: dict[str, list[str]] = {
    "usb_dfu": [
        r"\bDFU\b",
        r"\bUSB\b",
        r"Apple Mobile Device",
        r"Device Request",
        r"endpoint",
        r"setup packet",
        r"wLength",
        r"bLength",
    ],
    "dart_dma": [
        r"\bDART\b",
        r"\bDMA\b",
        r"USB DART",
        r"SIO DART",
        r"IOMMU",
        r"cache",
    ],
    "sep_mailbox": [
        r"\bSEP\b",
        r"sep_",
        r"mailbox",
        r"sio",
        r"client_reader",
    ],
    "image4_der_trust": [
        r"Image4",
        r"\bIM4[MP]\b",
        r"\bDER\b",
        r"\bASN\.?1\b",
        r"manifest",
        r"certificate",
        r"\bcert\b",
        r"Root CA",
        r"Secure Boot",
        r"\bRSA\b",
        r"\bECDSA\b",
        r"\bSHA[0-9-]*\b",
        r"\bAES\b",
        r"APTicket",
        r"nonce",
    ],
    "device_identity": [
        r"\bCPID\b",
        r"\bCPRV\b",
        r"\bCPFM\b",
        r"\bSCEP\b",
        r"\bBDID\b",
        r"\bECID\b",
        r"\bIBFL\b",
    ],
    "alloc_panic": [
        r"panic",
        r"assert",
        r"malloc",
        r"\bfree\b",
        r"heap",
        r"abort",
        r"NULL",
        r"overflow",
    ],
}

CATEGORY_SCORE = {
    "usb_dfu": 60,
    "dart_dma": 55,
    "sep_mailbox": 45,
    "image4_der_trust": 40,
    "device_identity": 30,
    "alloc_panic": 20,
}

LOAD_OPS = {"ldrb", "ldrh", "ldr", "ldrsw", "ldursb", "ldursh", "ldursw", "ldur"}
STORE_OPS = {"strb", "strh", "str", "stur", "sturh", "sturb"}
BRANCH_OPS = {"b", "bl", "blr", "br", "cbz", "cbnz", "tbz", "tbnz", "ret"}
COMPARE_OPS = {"cmp", "cmn", "subs", "adds", "ccmp"}
BARRIER_OPS = {"dmb", "dsb", "isb"}
CACHE_OPS = {"dc", "ic"}


@dataclass
class StringHit:
    offset: int
    vaddr: int
    text: str
    categories: list[str]


@dataclass
class XrefHit:
    string_vaddr: int
    ref_vaddr: int
    kind: str
    computed_vaddr: int
    signals: dict[str, int] = field(default_factory=dict)
    instructions: list[dict[str, str]] = field(default_factory=list)


@dataclass
class PointerRef:
    pointer_offset: int
    pointer_vaddr: int


@dataclass
class DumpReview:
    path: str
    sha256: str
    size: int
    soc: str
    iboot: str
    base: str
    category_counts: dict[str, int]
    interesting_strings: list[dict]
    anchors: list[dict]
    notes: list[str]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_dump_name(path: Path) -> tuple[str, str]:
    m = re.search(r"_(s5l[0-9]+|s[0-9]+|t[0-9]+)si_(iBoot-[^/]+)\.bin$", path.name)
    if not m:
        return "unknown", "unknown"
    return m.group(1), m.group(2)


def iter_ascii_strings(data: bytes, min_len: int) -> Iterable[tuple[int, str]]:
    start = None
    buf = bytearray()
    for idx, byte in enumerate(data):
        if 0x20 <= byte <= 0x7e:
            if start is None:
                start = idx
            buf.append(byte)
            continue
        if start is not None and len(buf) >= min_len:
            yield start, buf.decode("ascii", errors="replace")
        start = None
        buf.clear()
    if start is not None and len(buf) >= min_len:
        yield start, buf.decode("ascii", errors="replace")


def classify_string(text: str) -> list[str]:
    cats = []
    for category, rules in CATEGORY_RULES.items():
        if any(re.search(rule, text, re.IGNORECASE) for rule in rules):
            cats.append(category)
    return cats


def disassemble(data: bytes, base: int) -> list[CsInsn]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    md.detail = True
    # Raw ROMs interleave code, literal pools, tables, and data. Keep sweeping
    # after undecodable bytes so later functions can still contribute xrefs.
    md.skipdata = True
    return list(md.disasm(data, base))


def reg_name(insn: CsInsn, operand_idx: int) -> str | None:
    if len(insn.operands) <= operand_idx:
        return None
    op = insn.operands[operand_idx]
    if op.type != ARM64_OP_REG:
        return None
    return insn.reg_name(op.value.reg)


def imm_operand(insn: CsInsn, operand_idx: int) -> int | None:
    if len(insn.operands) <= operand_idx:
        return None
    op = insn.operands[operand_idx]
    if op.type != ARM64_OP_IMM:
        return None
    return op.value.imm


def mem_operand_base_disp(insn: CsInsn, operand_idx: int) -> tuple[str | None, int] | None:
    if len(insn.operands) <= operand_idx:
        return None
    op = insn.operands[operand_idx]
    if op.type != ARM64_OP_MEM:
        return None
    base = insn.reg_name(op.value.mem.base) if op.value.mem.base else None
    return base, op.value.mem.disp


def offset_for_vaddr(addr: int, base: int, size: int) -> int | None:
    off = addr - base
    if 0 <= off < size:
        return off
    return None


def pointer_target_at(data: bytes, base: int, addr: int, strings_by_vaddr: dict[int, StringHit]) -> int | None:
    off = offset_for_vaddr(addr, base, len(data))
    if off is None or off + 8 > len(data):
        return None
    ptr = int.from_bytes(data[off:off + 8], "little")
    if ptr in strings_by_vaddr:
        return ptr
    return None


def instruction_window(instructions: list[CsInsn], idx: int, radius: int) -> list[CsInsn]:
    start = max(0, idx - radius)
    end = min(len(instructions), idx + radius + 1)
    return instructions[start:end]


def summarize_signals(window: list[CsInsn]) -> dict[str, int]:
    signals = Counter()
    for insn in window:
        mnemonic = insn.mnemonic
        if mnemonic in LOAD_OPS:
            signals["loads"] += 1
            if mnemonic in {"ldrb", "ldrh", "ldursb", "ldursh"}:
                signals["small_field_loads"] += 1
        if mnemonic in STORE_OPS:
            signals["stores"] += 1
            if mnemonic in {"strb", "strh", "sturb", "sturh"}:
                signals["small_field_stores"] += 1
        if mnemonic in COMPARE_OPS:
            signals["compares"] += 1
        if mnemonic.split(".")[0] in BRANCH_OPS or mnemonic in BRANCH_OPS:
            signals["branches"] += 1
        if mnemonic in BARRIER_OPS:
            signals["barriers"] += 1
        if mnemonic in CACHE_OPS:
            signals["cache_ops"] += 1
    return dict(signals)


def format_instructions(window: list[CsInsn], max_instructions: int) -> list[dict[str, str]]:
    half = max(1, max_instructions // 2)
    if len(window) > max_instructions:
        mid = len(window) // 2
        window = window[max(0, mid - half):mid + half]
    return [
        {
            "vaddr": f"0x{insn.address:x}",
            "mnemonic": insn.mnemonic,
            "op_str": insn.op_str,
        }
        for insn in window[:max_instructions]
    ]


def find_string_xrefs(
    data: bytes,
    base: int,
    instructions: list[CsInsn],
    strings_by_vaddr: dict[int, StringHit],
    max_xrefs_per_string: int,
    window_radius: int,
    max_window_instructions: int,
) -> dict[int, list[XrefHit]]:
    xrefs: dict[int, list[XrefHit]] = defaultdict(list)
    adrp_state: dict[str, tuple[int, int, int]] = {}

    def add_xref(string_vaddr: int, ref_idx: int, kind: str, computed_vaddr: int) -> None:
        if len(xrefs[string_vaddr]) >= max_xrefs_per_string:
            return
        window = instruction_window(instructions, ref_idx, window_radius)
        xrefs[string_vaddr].append(
            XrefHit(
                string_vaddr=string_vaddr,
                ref_vaddr=instructions[ref_idx].address,
                kind=kind,
                computed_vaddr=computed_vaddr,
                signals=summarize_signals(window),
                instructions=format_instructions(window, max_window_instructions),
            )
        )

    def maybe_record_address(addr: int, ref_idx: int, kind: str) -> None:
        if addr in strings_by_vaddr:
            add_xref(addr, ref_idx, kind, addr)
            return
        ptr_target = pointer_target_at(data, base, addr, strings_by_vaddr)
        if ptr_target is not None:
            add_xref(ptr_target, ref_idx, f"{kind}_via_ptr", addr)

    for idx, insn in enumerate(instructions):
        mnemonic = insn.mnemonic
        if mnemonic == "adrp":
            dst = reg_name(insn, 0)
            page = imm_operand(insn, 1)
            if dst and page is not None:
                adrp_state[dst] = (page, idx, insn.address)
            continue

        if mnemonic == "adr":
            addr = imm_operand(insn, 1)
            if addr is not None:
                maybe_record_address(addr, idx, "adr")
            continue

        if mnemonic == "add":
            dst = reg_name(insn, 0)
            src = reg_name(insn, 1)
            imm = imm_operand(insn, 2)
            if dst and src and imm is not None and src in adrp_state:
                page, _, _ = adrp_state[src]
                maybe_record_address(page + imm, idx, "adrp_add")
            continue

        if mnemonic == "ldr":
            literal = imm_operand(insn, 1)
            if literal is not None:
                maybe_record_address(literal, idx, "ldr_literal")
                continue

            mem = mem_operand_base_disp(insn, 1)
            if mem is not None:
                base_reg, disp = mem
                if base_reg in adrp_state:
                    page, _, _ = adrp_state[base_reg]
                    maybe_record_address(page + disp, idx, "adrp_ldr")

    return xrefs


def find_pointer_refs(
    data: bytes,
    base: int,
    strings_by_vaddr: dict[int, StringHit],
    max_pointer_refs_per_string: int,
) -> dict[int, list[PointerRef]]:
    pointer_refs: dict[int, list[PointerRef]] = defaultdict(list)
    for string_vaddr in strings_by_vaddr:
        needle = string_vaddr.to_bytes(8, "little")
        start = 0
        while True:
            off = data.find(needle, start)
            if off < 0:
                break
            if len(pointer_refs[string_vaddr]) < max_pointer_refs_per_string:
                pointer_refs[string_vaddr].append(PointerRef(pointer_offset=off, pointer_vaddr=base + off))
            start = off + 1
    return pointer_refs


def rank_anchor(hit: StringHit, xrefs: list[XrefHit], pointer_refs: list[PointerRef]) -> int:
    score = max(CATEGORY_SCORE.get(cat, 0) for cat in hit.categories)
    score += min(len(xrefs), 5) * 10
    score += min(len(pointer_refs), 4) * 5
    if any(x.signals.get("small_field_loads", 0) for x in xrefs):
        score += 8
    if any(x.signals.get("stores", 0) for x in xrefs):
        score += 6
    if any(x.signals.get("barriers", 0) or x.signals.get("cache_ops", 0) for x in xrefs):
        score += 6
    return score


def review_dump(path: Path, args: argparse.Namespace) -> DumpReview:
    data = path.read_bytes()
    soc, iboot = parse_dump_name(path)
    strings = [
        StringHit(offset=off, vaddr=args.base + off, text=text, categories=classify_string(text))
        for off, text in iter_ascii_strings(data, args.min_string_len)
    ]
    interesting = [s for s in strings if s.categories]
    strings_by_vaddr = {s.vaddr: s for s in interesting}
    category_counts = Counter(cat for s in interesting for cat in s.categories)

    instructions = disassemble(data, args.base)
    pointer_refs = find_pointer_refs(data, args.base, strings_by_vaddr, args.max_pointer_refs_per_string)
    xrefs = find_string_xrefs(
        data,
        args.base,
        instructions,
        strings_by_vaddr,
        args.max_xrefs_per_string,
        args.window_radius,
        args.max_window_instructions,
    )

    ranked_strings = sorted(
        interesting,
        key=lambda s: (
            rank_anchor(s, xrefs.get(s.vaddr, []), pointer_refs.get(s.vaddr, [])),
            len(xrefs.get(s.vaddr, [])),
            len(pointer_refs.get(s.vaddr, [])),
            s.text,
        ),
        reverse=True,
    )
    interesting_strings = [
        {
            "offset": f"0x{s.offset:x}",
            "vaddr": f"0x{s.vaddr:x}",
            "categories": s.categories,
            "text": s.text[:240],
            "xref_count": len(xrefs.get(s.vaddr, [])),
            "pointer_ref_count": len(pointer_refs.get(s.vaddr, [])),
            "pointer_refs": [
                {"offset": f"0x{ref.pointer_offset:x}", "vaddr": f"0x{ref.pointer_vaddr:x}"}
                for ref in pointer_refs.get(s.vaddr, [])
            ],
        }
        for s in ranked_strings[:args.max_strings_per_dump]
    ]

    anchors = []
    for s in ranked_strings:
        sxrefs = xrefs.get(s.vaddr, [])
        spointer_refs = pointer_refs.get(s.vaddr, [])
        if not sxrefs and not spointer_refs:
            continue
        anchors.append(
            {
                "score": rank_anchor(s, sxrefs, spointer_refs),
                "offset": f"0x{s.offset:x}",
                "vaddr": f"0x{s.vaddr:x}",
                "categories": s.categories,
                "text": s.text[:240],
                "pointer_refs": [
                    {"offset": f"0x{ref.pointer_offset:x}", "vaddr": f"0x{ref.pointer_vaddr:x}"}
                    for ref in spointer_refs
                ],
                "xrefs": [
                    {
                        **asdict(x),
                        "string_vaddr": f"0x{x.string_vaddr:x}",
                        "ref_vaddr": f"0x{x.ref_vaddr:x}",
                        "computed_vaddr": f"0x{x.computed_vaddr:x}",
                    }
                    for x in sxrefs
                ],
            }
        )
        if len(anchors) >= args.max_anchors_per_dump:
            break

    notes = []
    if category_counts.get("usb_dfu"):
        notes.append("USB/DFU strings present; review xrefs for request parsing and length clamps.")
    if category_counts.get("dart_dma"):
        notes.append("DART/DMA strings present; review setup paths for map/unmap, residual, and cache/barrier ordering.")
    if category_counts.get("image4_der_trust"):
        notes.append("Image4/DER/trust strings present; use as signatures for mutable iBoot/firmware trust-parser twins.")
    if not anchors:
        notes.append("No simple ARM64 string xrefs recovered; use strings as binary-search anchors in a richer disassembler.")

    return DumpReview(
        path=str(path),
        sha256=sha256_file(path),
        size=len(data),
        soc=soc,
        iboot=iboot,
        base=f"0x{args.base:x}",
        category_counts=dict(category_counts),
        interesting_strings=interesting_strings,
        anchors=anchors,
        notes=notes,
    )


def build_report(args: argparse.Namespace) -> dict:
    dumps = [p for pattern in args.dumps for p in sorted(Path().glob(pattern))]
    if not dumps:
        raise SystemExit("no dumps matched")

    reviews = [review_dump(path, args) for path in dumps]
    summary = {
        "dump_count": len(reviews),
        "total_size": sum(r.size for r in reviews),
        "category_counts": dict(Counter(cat for r in reviews for cat, n in r.category_counts.items() for _ in range(n))),
        "xreferenced_anchor_count": sum(len(r.anchors) for r in reviews),
        "socs": [r.soc for r in reviews],
    }
    return {
        "provenance": {
            "lead": args.lead,
            "source_root": args.source_root,
            "source_rev": args.source_rev,
            "target_build": args.target_build,
            "boundary": "static SecureROM corpus; HOLD until replayed across a real Apple boundary",
            "victim": "HOLD",
            "input_sha256": "NONE",
            "artifact_sha256": "PENDING",
            "mode": "current",
        },
        "summary": summary,
        "dumps": [asdict(r) for r in reviews],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Review SecureROM dumps as static pattern-oracle material.")
    parser.add_argument("dumps", nargs="+", help="Glob(s) for raw SecureROM dumps")
    parser.add_argument("--base", type=lambda value: int(value, 0), default=0x100000000)
    parser.add_argument("--min-string-len", type=int, default=5)
    parser.add_argument("--max-strings-per-dump", type=int, default=40)
    parser.add_argument("--max-anchors-per-dump", type=int, default=12)
    parser.add_argument("--max-xrefs-per-string", type=int, default=6)
    parser.add_argument("--max-pointer-refs-per-string", type=int, default=8)
    parser.add_argument("--window-radius", type=int, default=10, help="Instruction radius around each recovered xref")
    parser.add_argument("--max-window-instructions", type=int, default=18)
    parser.add_argument("--lead", default="zzvertigo-securerom-pattern-review-20260727")
    parser.add_argument("--source-root", default="https://github.com/zzVertigo/SecureROMs")
    parser.add_argument("--source-rev", default="6781e16d7f6010a3083f0467b2069ac03769e651")
    parser.add_argument("--target-build", default="static-public-rom-corpus")
    parser.add_argument("--out", type=Path, default=Path("work/bootrom_pattern_hunt/reports/securerom_static_review.json"))
    args = parser.parse_args()

    report = build_report(args)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")

    print(f"[*] reviewed {report['summary']['dump_count']} dumps")
    print(f"[*] xreferenced anchors: {report['summary']['xreferenced_anchor_count']}")
    print(f"[*] wrote {args.out}")
    for category, count in sorted(report["summary"]["category_counts"].items()):
        print(f"    {category}: {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

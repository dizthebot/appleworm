#!/usr/bin/env python3
"""
create_usbliter8_surrogate.py

Generate a synthetic ARM64 BootROM-like binary that contains the ring-buffer
cursor-desync idiom at the heart of the usbliter8 bug class:

    - fixed ring reset   (sub cursor, cursor, #constant)
    - variable advance   (add cursor, cursor, length_reg)
    - dependent store    (str ... [cursor])
    - length load/bound  (ldr length, [device_field]; cmp length, #...)

The surrogate is intentionally NOT a real SecureROM. It exists only so the
BootROM-pattern-replay lane can be exercised end-to-end when no physical dump
is available. Replace it with a real dump (e.g. dumps/<soc>.bin) for actual
research.

Output: work/bootrom_pattern_hunt/dumps/synthetic_usbliter8_surrogate.bin
"""

import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import lief
except ImportError as exc:
    raise SystemExit("lief is required: pip install lief") from exc


AS_SRC = r"""
    .text
    .globl _start
    .align 12
_start:
    // ----- site 1: classic DWC2-style ring underflow -----
    sub  x9, x9, #24
    add  x9, x9, x10
    str  x8, [x9]
    ldr  w0, [x1]
    cmp  w0, #8
    b.ne 1f
1:
    nop

    // ----- site 2: same idiom on different registers -----
    sub  x12, x12, #12
    add  x12, x12, x13
    str  x11, [x12]
    ldr  w2, [x3]
    cmp  w2, #4
    b.eq 2f
2:
    nop

    // ----- site 3: read variant (ring_desync_read) -----
    sub  x15, x15, #24
    add  x15, x15, x16
    ldr  w14, [x15]
    ldr  w4, [x5]
    cmp  w4, #8
    b.ne 3f
3:
    nop

    // ----- site 4: length-trust bound without clamp -----
    ldr  w6, [x7]
    cmp  w6, #0x40
    b.gt 4f
    mov  x17, x6
4:
    nop

    // pad with nops to a reasonable ROM-ish size
    .rept 256
    nop
    .endr
"""


def assemble(source: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        sfile = Path(tmp) / "surrogate.s"
        ofile = Path(tmp) / "surrogate.o"
        sfile.write_text(source)
        subprocess.run(
            ["as", "-arch", "arm64", str(sfile), "-o", str(ofile)],
            check=True,
            capture_output=True,
            text=True,
        )
        parsed = lief.MachO.parse(str(ofile))
        binary = parsed if not isinstance(parsed, lief.MachO.FatBinary) else list(parsed)[0]
        for sec in binary.sections:
            try:
                flags = int(sec.flags)
            except TypeError:
                flags = sec.flags.value if hasattr(sec.flags, "value") else 0
            if sec.name == "__text" or (flags & 0x80000400):
                if sec.size and sec.content:
                    return bytes(sec.content)
    raise RuntimeError("could not extract __text from assembled object")


def main() -> int:
    parser = argparse.ArgumentParser(description="Create a synthetic usbliter8-style BootROM surrogate.")
    parser.add_argument("--out", type=Path, default=Path("dumps/surrogate/synthetic_usbliter8.bin"))
    parser.add_argument("--size", type=int, default=128 * 1024, help="Pad binary to this size")
    args = parser.parse_args()

    text = assemble(AS_SRC)
    if len(text) > args.size:
        raise SystemExit(f"assembled text ({len(text)} bytes) exceeds requested size ({args.size})")

    out = bytearray(args.size)
    out[:len(text)] = text

    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(out)
    print(f"[*] wrote {args.out}: {len(text)} bytes of code padded to {args.size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())

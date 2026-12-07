#!/bin/bash
set -euo pipefail
# Verify the BootROM-pattern-replay lead-generation path end-to-end.
# This creates a small synthetic target slice containing the ring-desync idiom,
# replays the synthetic usbliter8 patterns against it, and emits one APPLEWORM lead.
# Run manually; do not commit generated leads.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DATA_DIR="${APPLEWORM_BOOTROM_DATA_DIR:-$ROOT/work/bootrom_pattern_hunt}"
mkdir -p "$DATA_DIR/dumps" "$DATA_DIR/patterns" "$DATA_DIR/reports"

TARGET="$DATA_DIR/dumps/synthetic_target_slice.raw"
export TARGET
python3 - <<'PY'
import subprocess, tempfile
from pathlib import Path
import lief
import os

src = r'''
    .text
    .globl _start
    .align 12
_start:
    sub  x9, x9, #24
    add  x9, x9, x10
    str  x8, [x9]
    ldr  w0, [x1]
    cmp  w0, #8
    b.ne 1f
1:
    nop
    .rept 64
    nop
    .endr
'''
with tempfile.TemporaryDirectory() as tmp:
    s = Path(tmp)/'t.s'
    o = Path(tmp)/'t.o'
    s.write_text(src)
    subprocess.run(['as', '-arch', 'arm64', str(s), '-o', str(o)], check=True, capture_output=True)
    parsed = lief.MachO.parse(str(o))
    binary = parsed if not isinstance(parsed, lief.MachO.FatBinary) else list(parsed)[0]
    for sec in binary.sections:
        if sec.name == '__text' or (int(sec.flags) & 0x80000400):
            text = bytes(sec.content)
            break
    target = Path(os.environ["TARGET"])
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(text)
    print(f'wrote {len(text)} bytes to {target}')
PY

python3 "$SCRIPT_DIR/search_macos_patterns.py" \
    --patterns "$DATA_DIR/patterns/synthetic_usbliter8_ring_patterns.json" \
    --bins "$TARGET" \
    --raw --base 0x100000000 \
    --out "$DATA_DIR/reports/synthetic_usbliter8_target_test_matches.json"

cd "$ROOT"
python3 scripts/bootrom-pattern-lead-to-appleworm.py \
    "$DATA_DIR/reports/synthetic_usbliter8_target_test_matches.json" \
    ipados 23F84_test

echo "[*] lead generated. Verify with: bin/appleworm-mem lease -key <key> ..."

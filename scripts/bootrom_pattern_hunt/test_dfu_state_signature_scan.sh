#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")/../.." || exit 1

tmp="work/bootrom_pattern_hunt/test_dfu_state_signature_scan"
rm -rf "$tmp"
mkdir -p "$tmp/source"

python3 - "$tmp/fixture.bin" <<'PY'
import sys
from pathlib import Path

out = Path(sys.argv[1])
data = bytearray(b"\x00" * 64)
data += bytes.fromhex("21 06 00 00 00 00 00 00")
data += b"CPID:8020 SRTG:[iBoot] PWND:[usbliter8]"
for value in (0x41414242, 0x41424344, 0x42424242, 0x43434343, 133, 37):
    data += int(value).to_bytes(4, "little")
out.write_bytes(data)
PY

cat > "$tmp/source/exploit.c" <<'C'
enum { DFU_ABORT = 4 };
void f(void) {
    crazy_transfer(0, 0, 0);
    bus_reset_ep0_reopen(0);
    sleep_us(133);
}
C

APPLEWORM_LEADS_ROOT="$tmp/leads" python3 scripts/bootrom_pattern_hunt/dfu_state_signature_scan.py \
  --platform test --build fixture --emit-leads \
  --source-root "$tmp/source" \
  --out "$tmp/report.json" \
  "$tmp/fixture.bin"

python3 - "$tmp/report.json" <<'PY'
import json
import sys

report = json.load(open(sys.argv[1]))
assert report["cluster_count"] >= 2, report
assert report["lead_manifests"], report
names = {name for cluster in report["clusters"] for name in cluster["hit_names"]}
assert "dfu_abort_setup_packet" in names, names
assert "source_crazy_transfer" in names, names
print("dfu_state_signature_scan fixture ok")
PY

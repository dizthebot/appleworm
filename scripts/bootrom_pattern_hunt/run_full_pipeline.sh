#!/bin/bash
set -euo pipefail

# Full pipeline:
#   1. Extract ring-buffer patterns from a BootROM dump (or a synthetic surrogate)
#   2. Ensure iPad Pro M4 and MacBook IPSWs are extracted + im4p converted to raw
#   3. Replay patterns against raw iBoot / SEP / SPTM / TXM firmware
#   4. Generate combined report
#
# Usage:
#   ./run_full_pipeline.sh t8015 dumps/t8015.bin
#   ./run_full_pipeline.sh --surrogate

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DATA_DIR="${APPLEWORM_BOOTROM_DATA_DIR:-$ROOT/work/bootrom_pattern_hunt}"
SOC=""
ROM_DUMP=""
SURROGATE=0

while [[ "$#" -gt 0 ]]; do
    case "$1" in
        --surrogate)
            SURROGATE=1
            shift
            ;;
        -*)
            echo "Unknown option: $1" >&2
            echo "Usage: $0 [--surrogate | <soc> <rom_dump.bin>]" >&2
            exit 1
            ;;
        *)
            if [[ -z "$SOC" ]]; then
                SOC="$1"
            elif [[ -z "$ROM_DUMP" ]]; then
                ROM_DUMP="$1"
            else
                echo "Unexpected argument: $1" >&2
                exit 1
            fi
            shift
            ;;
    esac
done

mkdir -p "$DATA_DIR/dumps" "$DATA_DIR/patterns" "$DATA_DIR/reports"

if [[ "$SURROGATE" -eq 1 ]]; then
    SOC="synthetic_usbliter8"
    ROM_DUMP="$DATA_DIR/dumps/surrogate/synthetic_usbliter8.bin"
    if [[ ! -s "$ROM_DUMP" ]]; then
        echo "[*] generating synthetic usbliter8 surrogate ..."
        python3 "$SCRIPT_DIR/create_usbliter8_surrogate.py" --out "$ROM_DUMP"
    fi
    echo "WARNING: using synthetic surrogate. Replace with a real SecureROM dump for actual research." >&2
fi

if [[ -z "$SOC" || -z "$ROM_DUMP" ]]; then
    echo "Usage: $0 [--surrogate | <soc> <rom_dump.bin>]" >&2
    echo "Example: $0 t8015 dumps/t8015.bin" >&2
    exit 1
fi

if [[ "$ROM_DUMP" != /* && ! -s "$ROM_DUMP" && -s "$DATA_DIR/$ROM_DUMP" ]]; then
    ROM_DUMP="$DATA_DIR/$ROM_DUMP"
fi

# 1. Extract patterns from BootROM
echo "[*] extracting patterns from $ROM_DUMP ..."
python3 "$SCRIPT_DIR/extract_ring_patterns.py" "$ROM_DUMP" \
    --base 0x100000000 \
    --soc "$SOC" \
    --out "$DATA_DIR/patterns/${SOC}_ring_patterns.json"

# 2. Extract IPSWs if needed, then convert im4p payloads to raw
for ws in "$ROOT/work/ipad_m4_firmware" "$ROOT/work/macbook_firmware"; do
    if [[ -d "$ws" ]]; then
        echo "[*] checking $ws ..."
        if [[ ! -d "$ws/extracted" ]]; then
            if [[ -x "$ws/post-download-extract.sh" ]]; then
                "$ws/post-download-extract.sh"
            else
                echo "[!] $ws has no post-download-extract.sh; skipping" >&2
                continue
            fi
        else
            echo "    already extracted"
        fi
        if [[ -x "$ws/convert-im4p-to-raw.sh" ]]; then
            "$ws/convert-im4p-to-raw.sh" "$ws/extracted"
        fi
    fi
done

# 3. Collect raw firmware binaries (iBoot, SEP, SPTM, TXM)
RAW_BINS=()
for ws in ../ipad_m4_firmware ../macbook_firmware; do
    if [[ -d "$ws/extracted" ]]; then
        while IFS= read -r -d '' f; do
            RAW_BINS+=("$f")
        done < <(find "$ws/extracted" -type f \( -name 'iBoot*.raw' -o -name 'iBootData*.raw' -o -name 'sep-firmware*.raw' -o -name 'sptm*.release' -o -name 'txm.*.release' \) -print0)
    fi
done

if [[ ${#RAW_BINS[@]} -eq 0 ]]; then
    echo "[!] no raw firmware found. Wait for downloads or run extraction manually." >&2
    exit 1
fi

echo "[*] collected ${#RAW_BINS[@]} raw firmware binaries"

# 4. Replay patterns against raw ARM64 firmware (base 0x100000000 is standard for iBoot/SEP)
echo "[*] replaying patterns against raw firmware ..."
python3 "$SCRIPT_DIR/search_macos_patterns.py" \
    --patterns "$DATA_DIR/patterns/${SOC}_ring_patterns.json" \
    --bins "${RAW_BINS[@]}" \
    --raw --base 0x100000000 \
    --out "$DATA_DIR/reports/${SOC}_firmware_matches.json"

echo "[*] done. Report: $DATA_DIR/reports/${SOC}_firmware_matches.json"

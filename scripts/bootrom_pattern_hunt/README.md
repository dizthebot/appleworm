# BootROM pattern-hunt campaign

Goal: extract bug-class idioms from Apple SecureROM dumps and replay them against in-scope, mutable Apple code on macOS / iOS.

Scope clarification: SecureROM itself is immutable and largely outside standard ASB remediation, but the *patterns* inside it are highly portable. This campaign treats the ROM as a pattern oracle, not a submission target. Any fresh ROM bug found on a currently supported device may still be reportable through the appropriate channel; the primary output is leads in mutable firmware and macOS host software.

## Directory layout

```
scripts/bootrom_pattern_hunt/
├── README.md                       # tracked helper docs
├── extract_ring_patterns.py        # scan a raw BootROM dump for ring-buffer/desync idioms
├── dfu_state_signature_scan.py     # passive usbliter8-class DFU/EP0 state-machine scanner
├── review_rom_corpus.py            # string-anchored review of ROM surfaces and xrefs
├── search_dart_constants.py        # replay DART/MMIO string and immediate constants
├── search_macos_patterns.py        # replay extracted signatures against macOS binaries
├── create_usbliter8_surrogate.py   # synthetic dry-run fixture
├── run_full_pipeline.sh            # manual pipeline wrapper
└── test_lead_generation.sh         # manual lead-generation fixture

work/bootrom_pattern_hunt/
├── patterns/                       # generated JSON signatures
├── dumps/                          # place raw BootROM dumps here (not committed)
└── reports/                        # per-build reports
```

## Prerequisites

- Python 3.11+
- Capstone 5.x (`pip install capstone`)
- An ARM64 Apple SecureROM dump (raw binary)
- macOS/iOS binaries to search (kernelcache, DEXTs, dyld caches)

## Extraction pipeline

### 1. Obtain a BootROM dump

Options, in order of preference:

1. **Existing public research dump** for a device you own (A5–A11 checkm8 devices have public dumps).
2. **Dump from an owned checkm8 device** (A11 and older) using public tools.
3. **Dump from an owned A12/A13 device** using the public usbliter8 PoC primitive.

Place the raw dump at `work/bootrom_pattern_hunt/dumps/<soc>.bin` (e.g., `work/bootrom_pattern_hunt/dumps/t8020.bin`).

### 2. Run ring-pattern extraction

```bash
python3 scripts/bootrom_pattern_hunt/extract_ring_patterns.py work/bootrom_pattern_hunt/dumps/t8020.bin \
    --base 0x100000000 \
    --min-function-size 32 \
    --out work/bootrom_pattern_hunt/patterns/t8020_ring_patterns.json
```

Output JSON contains candidate sites with:

- fixed ring reset (constant subtract)
- variable cursor advance from a loaded/derived length
- short-packet length load near the loop
- nearby memory store (write) vs load (read)
- weak `length_trust_bound` sites for static triage

### 2b. Review the ROM corpus as pattern-oracle material

The generic matcher intentionally misses string-adjacent parser/setup surfaces.
Use the review helper to rank DFU/USB, DART/DMA, SEP, Image4/DER, device
identity, and panic/allocation anchors, then inspect recovered ARM64 xrefs:

```bash
python3 scripts/bootrom_pattern_hunt/review_rom_corpus.py \
    'work/bootrom_pattern_hunt/dumps/zzVertigo_SecureROMs_*.bin' \
    --out work/bootrom_pattern_hunt/reports/zzVertigo_SecureROMs_static_review.json
```

The report is HOLD/static-only by design. Promote only by replaying the pattern
into mutable Apple firmware or a real host/device delivery boundary.

### 2c. Replay DART/MMIO constants

If the static review finds DART table entries, replay the string and MMIO
constant materialization against mutable firmware:

```bash
python3 scripts/bootrom_pattern_hunt/search_dart_constants.py \
    'work/variant-bootrom-pattern-replay/raw/ipados_*/*' \
    --out work/bootrom_pattern_hunt/reports/a12_dart_constants_ipados.json
```

Exact low-dword hits alone are weak because firmware contains pointer/data
tables. Prioritize wide-immediate hits with nearby loads/stores/calls.

### 2d. Scan DFU/EP0 state-machine signatures

The ring matcher does not model usbliter8's USB state-machine behavior. Use the
DFU scanner to passively search staged ROM dumps, mutable firmware, and optional
public PoC source checkouts for structured indicators:

```bash
python3 scripts/bootrom_pattern_hunt/dfu_state_signature_scan.py \
    --platform ipados --build 23F84 --emit-leads \
    --source-root /path/to/usbliter8 \
    --out work/bootrom_pattern_hunt/reports/ipados_23F84_dfu_state_signatures.json \
    'work/bootrom_pattern_hunt/dumps/*.bin' \
    'work/variant-bootrom-pattern-replay/raw/ipados_*/*'
```

Covered indicators include Apple DFU `0x05ac:0x1227`, `CPID:` / `PWND:[`
serial markers, the `21 06 00 00 00 00 00 00` DFU_ABORT setup packet, EP0
reset/reopen source tokens, ACK-counted SETUP loops, usbliter8 timing constants,
fixed setup dwords, and USB DART/DMA strings. The output is HOLD/static-only
until a real mutable Apple victim or host/device boundary is proven.

### 3. Replay signatures against macOS binaries

```bash
python3 scripts/bootrom_pattern_hunt/search_macos_patterns.py \
    --patterns work/bootrom_pattern_hunt/patterns/t8020_ring_patterns.json \
    --bins /System/Library/KernelCollections/SystemKernelExtensions.kc \
           /System/Library/DriverExtensions/*.dext/Contents/MacOS/* \
    --out work/bootrom_pattern_hunt/reports/macos_26.5_ring_matches.json
```

`length_trust_bound` replay is intentionally capped with `--max-length-trust-matches-per-binary` (default `3`) because it is a weak static hint, not proof.

### 4. Manual triage

For each match:

1. Decode the faulting instruction: `str` = write, `ldr` = read.
2. Trace 2+ caller frames per `apple-verify-memsafety`.
3. Confirm attacker-controlled length reaches the site across a real boundary.
4. Only then escalate to a PoC / Target Flag push.

## Pattern taxonomy

The scripts hunt four families derived from the usbliter8 class:

| Family | Idiom | macOS twin to check |
|--------|-------|---------------------|
| Ring-wrap desync | constant ring reset vs variable length advance | USB serial DEXT `rxComplete`, `IOUserUSBSerial::handleRxPacket` |
| Length-trust copy | loaded `wLength`/`bLength` used as loop bound without clamp | `IOUSBHostFamily` descriptor walks, HID report parsers |
| Residual underflow | `requested - residual` with no `residual <= requested` clamp | `AppleUSBXHCIRequest::update` residual accounting |
| Setup-packet trust | 8-byte device request parsed before auth/state validation | USB host controller setup handlers |

## Full pipeline (one command)

Once you have a SecureROM dump and the firmware downloads have finished, run everything:

```bash
scripts/bootrom_pattern_hunt/run_full_pipeline.sh t8015 work/bootrom_pattern_hunt/dumps/t8015.bin
```

This will:
1. Extract ring patterns from the ROM dump.
2. Extract the iPad Pro M4 / MacBook IPSWs if not already done.
3. Replay patterns against `iBoot*`, `kernelcache*`, and `sepfirmware*` from both devices.
4. Write a combined report to `reports/t8015_firmware_matches.json`.

### No dump yet? Use the synthetic surrogate for a dry-run

If you do not have a physical SecureROM dump yet, a synthetic usbliter8-style
surrogate lets you exercise the whole APPLEWORM integration end-to-end:

```bash
scripts/bootrom_pattern_hunt/run_full_pipeline.sh --surrogate
```

The surrogate is **not** a real BootROM. It only proves the pipeline works.
Set `APPLEWORM_BOOTROM_USE_SURROGATE=1` to make the autostage lane run with it:

```bash
APPLEWORM_BOOTROM_USE_SURROGATE=1 bash scripts/variant-bootrom-pattern-replay.sh --platform ipados
```

## APPLEWORM integration

Three firmware lanes are now wired into `scripts/variant-autostage.sh`:

### BootROM pattern replay (`scripts/variant-bootrom-pattern-replay.sh`)

On each autostage pass it:

1. Collects every `dumps/<soc>.bin` and `dumps/public/<soc>.bin` SecureROM dump.
2. Extracts ring-buffer/desync patterns from each dump.
3. Extracts raw `iBoot*`, `sep-firmware*`, `sptm*`, and `txm*` from the last
   five staged IPSWs per platform.
4. Replays the patterns and converts matches into APPLEWORM lead manifests under
   `work/leads/brp_*` via `scripts/bootrom-pattern-lead-to-appleworm.py`.

If no dumps are present, the lane is a no-op unless
`APPLEWORM_BOOTROM_USE_SURROGATE=1` is set.

### BootROM DFU state-machine leads (`scripts/variant-bootrom-dfu-state-leads.sh`)

This lane passively scans staged SecureROM dumps plus extracted iBoot/SEP/SPTM/TXM
raw firmware for usbliter8-class DFU/EP0 signatures. Optional PoC source roots
can be supplied with `APPLEWORM_USBLITER8_SOURCE_ROOTS=/path/to/usbliter8:/path/two`.
It emits reports under `work/bootrom_pattern_hunt/reports/*_dfu_state_signatures.json`
and creates `work/leads/dfu_*` manifests only for high-signal static clusters.
It never sends USB traffic and never treats public PoC source as Gate-0 proof.

### Static firmware lead generator (`scripts/variant-firmware-static-leads.sh`)

A companion lane that does **not** require a physical SecureROM dump. It scans
staged/decrypted IPSWs for hardcoded private keys, suspicious certificates,
dev/test/local trust roots, and trust-boundary symbols, then emits APPLEWORM lead
manifests under `work/leads/fsl_*`.

Run manually for one platform:

```bash
bash scripts/variant-firmware-static-leads.sh --platform ipados
```

Or run the Python scanner directly against an extracted firmware tree:

```bash
python3 scripts/firmware-static-lead-generator.py \
  --firmware-root work/ipad_m4_firmware/extracted/23F84__iPad16,3_4_5_6 \
  --platform ipados --build 23F84
```

Validated on iPad Pro M4 26.5.2 (23F84): it emits leads for the FDR-LOCAL
and FDR-LOCAL-V1 private signing keys, plus 30+ additional certificates and
symbol-based trust-boundary signals. See `skills/firmware-static-leads/SKILL.md`
for triage and Gate-0 guidance.

## Lead-generation test fixture

To verify the lead path without a real dump or real firmware match:

```bash
scripts/bootrom_pattern_hunt/test_lead_generation.sh
```

This creates a small synthetic target slice, finds the ring-desync idiom,
and emits one `brp_*` lead. Clean up generated test artifacts afterwards.

## Hardware extraction checklist

See `memory-snapshot/project_bootrom_pattern_hunt_20260722.md` for the full checklist.

## Bounty/scope note

- **Mutable Apple firmware** (iBoot, SEPOS where patchable, AirPods H-series, baseband): in scope if a fresh bug is found.
- **Immutable SecureROM on supported devices**: reportable, but no patch possible; value depends on Apple's current acquisition posture.
- **3rd-party accessory firmware** (Airoha, etc.): out of scope for ASB.
- **Already-public bugs** (e.g., usbliter8): closed for bounty regardless of scope.

# ImageIO ETC XPC LLM/Disassembly Steering

## Purpose

Use AFL as the executor while LLM review uses deterministic disassembly and
runtime crash evidence to keep the campaign focused on the single trusted
length field in the ETCReadPlugin XPC path.

## Model Policy

- Planning: heavy profile for disassembly/caller review around
  `ETCReadPlugin::decodeETCtoRGBX`, leaf selection, seed boundary design, and
  mutation hypothesis generation.
- Monitoring: light profile for fuzzer_stats summaries, crash/hang routing, and
  confirming live execution still reaches `com.apple.ImageIOXPCService`.
- Refresh: heavy profile when stop-or-rotate fires, a new ImageIO or KTX build
  appears, or the light monitor cannot explain stalled novelty.

## Disassembly Sources

- ImageIO.framework dyld shared cache disassembly around
  `ETCReadPlugin::decodeImageImp`, `ETCReadPlugin::decodeETCtoRGBX`, and
  `nv::DecompressETC_EAC`.
- BC sibling comparison (`BCReadPlugin::decodeDXTCtoRGBX`) to confirm the
  missing `min(len, fileSize - offset)` clamp.
- Crash reports from `work/coverage-fuzz/imageio-etc-xpc/out/default/crashes`
  and `~/Library/Logs/DiagnosticReports/ImageIOXPCService-*.ips`.

## Target Functions

- `ETCReadPlugin::decodeImageImp`
- `ETCReadPlugin::decodeETCtoRGBX`
- `nv::DecompressETC_EAC`

## Input Grammar

A 32-byte little-endian mutation record that drives a fixed valid KTX file
through the ImageIO XPC decode path. Only width, height, format, image type,
rowBytes, offset, and length are mutated; all other XPC plugin state bytes are
preserved from the server-captured template.

## Mutation Hypotheses

- `lengths[0]` is the primary trusted field. Bias mutations to the exact
  source boundary, the expected ETC block size, and small/large extremes.
- Width/height/rowBytes are secondary: they change the decoder's expected
  output size but the source over-read is driven by `lengths[0]`.
- `itype == 1` (IOSurface destination) is a separate path that may turn the
  OOB read into a write into an attacker-supplied surface; explore it after
  the read primitive is stable.

## Coverage Objectives

- AFL crash reproduction on ImageIOXPCService at least once per micro tier.
- Fresh `ImageIOXPCService-*.ips` artifacts for every unique crashing input.
- No dumb-mode or blind byte-level mutation; all mutations map to a documented
  XPC blob field.

## Stop or Rotate

- If sustained fuzzing produces no ImageIOXPCService crash for 30 minutes,
  refresh by checking whether the current build still has the unclamped
  `lengths[idx]` path.
- If `fuzzer_stats` shows execution but no crashes, verify the template KTX
  still reaches `ETCReadPlugin::decodeETCtoRGBX` and that `lengths[0]` is
  actually being substituted at offset `0x120`.
- Do not accept light-model dead/exhausted verdicts without a fresh disasm
  slice.

## Refresh Triggers

- New macOS/ImageIO build or dyld shared cache change.
- Apple patch to `ETCReadPlugin` or `nv::DecompressETC_EAC`.
- AFL cycles_wo_finds exceeding the campaign window.

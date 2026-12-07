# ImageIO AFL Campaign

This campaign is the first APPLEWORM-managed replacement for the hand-built
`~/jackalope-m2` runtime. It is intentionally a campaign spec, not a hardcoded
special case: new parser fuzzers should add a sibling spec under
`config/campaigns/` and tracked assets under `campaigns/`.

## Steering

Target path:

`CGImageSourceCreateWithURL` -> `CGImageSourceGetCount` ->
`CGImageSourceCopyPropertiesAtIndex` -> `CGImageSourceCreateImageAtIndex`.

The harness forces runtime reach into ImageIO's container sniffers and decoders
using real files, not fake in-process object graphs. AFL++/Frida supplies edge
coverage for the shipped framework, and the campaign refuses `-n` dumb mode.
The campaign spec names the target symbols and mutation fields; `micro` tier
must show execution and edge movement before sustained launchd fuzzing starts.

`LLM_DISASM_STEERING.md` is mandatory. AFL++/Frida is the fast execution loop;
heavy-model LLM/disassembly review chooses target leaves, seed grammar, and
mutation hypotheses, while a light-model monitor checks fuzzer stats and asks
for a heavy refresh when novelty stalls.

## Seed Structure

The generated corpus contains valid tiny PNG, GIF, BMP, and PPM files. These
formats keep clear fields for a mutator to preserve or steer:

- magic/signature bytes and file type dispatch
- dimensions, stride, and raster size
- chunk or table lengths
- palette/global color table presence
- compressed or block-coded payload boundaries

Seeds must decode at least far enough for ImageIO to count or inspect an image.
Mutations should keep the container parseable and bias count/size/index/type
fields that map to ImageIO parser branches. Blind random fuzzing is not allowed.

## Tiers

- `stage`: rebuild scratch from tracked source, compile harness, regenerate
  seeds, preserve existing `out/` unless cleanup policy forces archival.
- `smoke`: run the harness once against every seed and fail before AFL if any
  seed times out or exits non-zero.
- `micro`: run AFL++ briefly and require `execs_done` and `edges_found` before
  allowing sustained fuzzing.
- `sustained`: run only after `stage` and `smoke` pass and the resource guard
  confirms disk, memory, CPU load, and output size are within policy.

## Scratch And Cleanup

All mutable state lives under `work/coverage-fuzz/imageio`. That directory may
be deleted at any time; `scripts/stage-campaign.py imageio-afl` recreates it
from tracked assets. Crashes, hangs, `fuzzer_stats`, and `plot_data` are archived
under `work/campaign-archives/imageio-afl` before destructive cleanup.

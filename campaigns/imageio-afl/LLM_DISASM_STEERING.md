# ImageIO LLM/Disassembly Steering

## Purpose
Use AFL++/Frida as the fast coverage executor while LLM review uses deterministic disassembly, runtime reach evidence, and fuzzer statistics to keep the campaign focused on parser code that can plausibly produce exploitable memory-safety behavior.

## Model Policy
- Planning: use the heavy profile for disassembly/caller review, target leaf selection, seed grammar design, and mutation hypothesis generation.
- Monitoring: use the light profile for `fuzzer_stats` summaries, crash/hang routing, and checking whether live execution still matches this steering artifact.
- Refresh: use the heavy profile when stop-or-rotate fires, when a new ImageIO CVE or dyld build appears, or when the light monitor cannot explain low novelty.

The LLM requests deterministic disassembly and symbol slices from tools, then reasons over them. Do not treat a light-model stats summary as a disassembly verdict.

## Decision Challenge
- Challenge target leaf, seed family, mutation priority, stop, rotate, no-novelty, and dead-campaign decisions.
- Require disassembly or symbol context, AFL++/Frida reach evidence, seed grammar rationale, and failed hypothesis notes before accepting a strategy change.
- Reject light-model dead/exhausted conclusions and fuzzing-time-alone conclusions.
- Push by asking the heavy reviewer for an alternate decoder leaf, narrower disassembly slice, refreshed seed grammar, or lease-yield/relaunch plan with history recorded.

## Disassembly Anchors
- `CGImageSourceCreateWithURL`
- `CGImageSourceGetCount`
- `CGImageSourceCopyPropertiesAtIndex`
- `CGImageSourceCreateImageAtIndex`

The steering task is to inspect ImageIO symbol/caller context anchors, identify decoder-specific leaves reached by current seed families, and choose the next seed grammar or mutation field before extending sustained fuzzing time.

## Current Seed Families
- PNG: signature, IHDR dimensions, IDAT compressed payload, chunk length/CRC relationships.
- GIF: logical screen dimensions, global color table flags, image descriptor bounds, LZW payload boundaries.
- BMP: DIB header size, width/height, stride, pixel offset, row padding.
- PPM: magic, ASCII dimensions, maxval, raster size.

## Mutation Hypotheses
- Bias count, size, index, stride, palette, and compressed-block boundary fields over blind byte noise.
- Preserve enough structure to reach `CGImageSourceGetCount`, property extraction, and image materialization.
- Use LLM/disassembly review to add a new seed family when AFL++/Frida shows execution without edge or corpus novelty.

## Coverage Objectives
- If `fuzzer_stats.edges_found` stays near the micro-tier floor, do not keep spending sustained runtime; update target leaf, seed grammar, or harness reach first.
- Release the intensive fuzzing lane when the campaign is busy but not producing novelty so APPLEWORM can continue higher-value lead and variant work.

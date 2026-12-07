# CoreText Font Parser Steering

## Goal

Drive a fresh A/S-tier closed-parser fuzzing lane after the ImageIO lane was retired for sustained low coverage and zero crashes. Focus on Apple font parsing surfaces that can be reached by real files in preview, document, browser, message, and rendering workflows, then route any crash toward a distinct Apple victim/consumer before considering bounty evidence.

## Anchors

- `CGFontCreateWithDataProvider`
- `CGFontCopyTableForTag`
- `CTFontCreateWithGraphicsFont`
- `CTFontCopyAvailableTables`
- `CTFontCopyTable`
- CoreText/CoreGraphics SFNT, OpenType, TrueType Collection, glyph, variation, color glyph, and shaping/layout table parsing paths.

## Seed Grammar

Seeds are valid host Apple fonts copied at staging time. Treat them as SFNT/TTC containers with:

- Magic/version: `0x00010000`, `OTTO`, `true`, `ttcf`.
- Table directory count, search parameters, and table records.
- Table checksums, offsets, and lengths.
- Required parser tables: `head`, `hhea`, `maxp`, `cmap`, `name`, `OS/2`, `post`.
- Deep parser tables: `glyf`, `loca`, `CFF `, `GPOS`, `GSUB`, `kern`, `vhea`, `vmtx`, `COLR`, `CPAL`, `fvar`, `gvar`, `avar`, `STAT`, `mort`, `morx`, `sbix`.

## Mutation Hypotheses

- Keep magic and coarse table directory structure valid while skewing offsets, lengths, and cross-table counts.
- Prefer count/size/index disagreement across `maxp`, `loca`, `glyf`, `cmap`, variation, and color glyph tables.
- Bias table-level mutations rather than random byte noise; refresh seed grammar when coverage flattens.
- Preserve enough font validity for `CGFontCreateWithDataProvider` and `CTFontCopyTable` to reach parser code.

## Coverage Objectives

- AFL++/Frida `edges_found`, `corpus_found`, and `fuzzer_stats` progress in CoreText/CoreGraphics parser paths.
- Queue entries tied to a table family or mutation hypothesis, not anonymous byte offsets.
- Crash/hang triage that records exact seed, mutated table tags, framework stack, and distinct-victim conversion route.

## Stop Or Rotate

- If execution continues without edge/corpus/crash novelty for the configured campaign window, pause sustained fuzzing and ask the heavy reviewer for a new table family, disassembly slice, or seed grammar.
- If micro coverage stays near the floor, do not extend runtime; change the harness reach or seed family first.
- If a target table family is saturated, yield the intensive lease and rotate to another Apple parser class rather than re-running stale seeds.
